#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Reject changed compact import roots, complete native text and runtime receipts."""
from __future__ import annotations
import argparse,copy,json,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('Import-start runtime binding requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import build_disk_init_runtime as runtime
import disk_init_import_start_runtime_build_support as owner


def reject(name,action,controls):
    try:
        action()
    except (AssertionError,KeyError,ValueError) as error:
        controls.append(dict(name=name,status='REJECT',exception=type(error).__name__))
    else:
        raise AssertionError(('changed binding accepted',name))


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--runtime-report',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args();out=args.output.resolve();out.mkdir(parents=True,exist_ok=False)
    report=dict(schema='heptakernel.disk-init-import-start-runtime-binding-test.v1',status='FAIL',
        native_executions=0,qemu_boots=0,runtime_qualified=False,full_rewrite_complete=False,
        full_linux_acceptance='HOLD',runtime_report=owner.identity(args.runtime_report.resolve()),output=str(out))
    try:
        built=json.loads(args.runtime_report.read_bytes());runtime.verify_runtime(built)
        layer=built['native'];assert layer['schema']==owner.SCHEMA and layer['linked_object_count']==88
        predecessor=owner.read_preserved_runtime(layer);assert predecessor['linked_object_count']==87
        assert layer['object_paths'][:87]==predecessor['object_paths']
        assert layer['object_sha256'][:87]==predecessor['object_sha256']
        assert layer['ordinary_graph_sizes']==predecessor['ordinary_graph_sizes']+[2]
        assert layer['import_start_existing_objects_unchanged']==87
        part=layer['import_start'];gate=part['graph']['prelink']
        assert (gate['objects'],gate['records'],gate['relocations'],gate['object_capacity'],gate['code'])==(2,3,1,24,0)
        physical=built['physical_binding'];symbols=physical['symbols']
        paths=[Path(built['executable'][key]['path']) for key in ('linked','image')]
        binding=runtime.import_start_binding(*paths,symbols)
        assert binding==built['native_import_start_binding']
        assert binding['root_bytes']==[4194304,107,83120]
        assert binding['provider_root_bytes']==[4194304,107,9024]
        assert (binding['state_offset'],binding['phase_offset'],binding['import_count_offset'])==(74096,16,56)
        assert binding['provider_status_bits']==binding['coordinator_status_bits']==64
        assert binding['phase4_and_import_count_owned_by_hia'] and not binding['assembly_phase_or_count_publications']
        assert binding['snapshot_success_required_before_import'] and binding['exec_start_only_after_import_success']
        views=runtime.import_start_physical_views(symbols,physical['allocated_load_segments'],physical['resident_roots'])
        assert views==physical['native_import_start_containment'] and views['views']==physical['native_import_start_views']
        assert views['provider_regions']==dict(disk=[0,4194304],request=[0,107],state=[74096,9024])
        assert views['startup_preserved_regions']==[[0,16],[24,32],[64,74032]]
        assert views['all_four_active_stacks_excluded'] and views['new_resident_roots']==0
        assert views['startup_ends_before_saved_registers'] and views['three_public_roots_pairwise_disjoint']
        assert runtime.physical_binding(paths[0])==physical
        assert runtime.exec_start_binding(*paths,symbols)==built['native_exec_start_binding']
        parsed=[runtime.elf(path.read_bytes()) for path in paths]
        texts=[owner.import_start_graph_text_binding(layer,image) for image in parsed]
        assert texts[0]==texts[1] and set(texts[0])=={owner.EXPORT,owner.component.PROVIDER}
        controls=[]
        for name,change in (
            ('missing-predecessor',lambda row:row.pop('preserved_paging_start_runtime_report')),
            ('predecessor-sha',lambda row:row['preserved_paging_start_runtime_report'].update(sha256='0'*64)),
            ('predecessor-bytes',lambda row:row['preserved_paging_start_runtime_report'].update(bytes=row['preserved_paging_start_runtime_report']['bytes']+1)),
            ('predecessor-path',lambda row:row['preserved_paging_start_runtime_report'].update(path=str(out/'wrong-report.json'))),
            ('embedded-predecessor',lambda row:row.update(preserved_paging_start_runtime_native={})),
            ('predecessor-storage',lambda row:row.update(import_start_predecessor_storage='unchecked-json'))):
            changed=dict(layer);changed['preserved_paging_start_runtime_report']=dict(layer['preserved_paging_start_runtime_report'])
            change(changed);reject(name,lambda:owner.read_preserved_runtime(changed),controls)
        for name,change in (
            ('omitted-transitive-source',lambda row:row['source_inputs'].pop('tests/disk_init_memory_build_support.py')),
            ('extra-source',lambda row:row['source_inputs'].update(
                {'tests/test_disk_init_import_start_runtime_binding.py':owner.identity(Path(__file__).resolve())}))):
            changed=copy.deepcopy(part);change(changed)
            reject(name,lambda:owner.component.verify(changed),controls)
        site=symbols['import_start_arguments_site'];returned=symbols['import_call_return']
        targets=[('disk-base',site+1),('disk-length',site+6),
            ('request-base',site+13),('request-length',site+18),
            ('startup-base',site+25),('startup-length',site+31),
            ('coordinator-target',symbols['import_call_site']+1),
            ('status-width',returned),('refusal-branch',returned+4),
            ('snapshot-status-width',symbols['snapshot_call_return']),
            ('snapshot-refusal-branch',symbols['snapshot_call_return']+4)]
        for index,(path,image) in enumerate(zip(paths,parsed,strict=True)):
            original=path.read_bytes()
            def corrupt(label,address):
                sections=[section for section in image['sections'].values()
                    if section['type']!=8 and section['address']<=address<section['address']+section['size']]
                assert len(sections)==1
                section=sections[0];offset=section['offset']+address-section['address']
                raw=bytearray(original);raw[offset]^=1
                target=out/(str(image['bits'])+'-'+label+'.elf');target.write_bytes(raw)
                return target
            for label,address in targets+[('fixed-import-query',symbols['import_request']+16)]:
                target=corrupt(label,address);pair=list(paths);pair[index]=target
                reject(str(image['bits'])+'-'+label,lambda:runtime.import_start_binding(*pair,symbols),controls)
            for name,row in texts[index].items():
                for position,offset in (('first',0),('middle',row['text_bytes']//2),('last',row['text_bytes']-1)):
                    target=corrupt('native-'+name+'-'+position,row['text_base']+offset)
                    reject(str(image['bits'])+'-native-'+name+'-'+position,
                        lambda:owner.import_start_graph_text_binding(layer,runtime.elf(target.read_bytes())),controls)
        for label,change in (
            ('old-phase-in-assembly',lambda row:row.update(import_phase_site=row['import_start_arguments_site'])),
            ('old-count-in-assembly',lambda row:row.update(import_count_site=row['import_start_arguments_site'])),
            ('gap-before-arguments',lambda row:row.update(import_start_arguments_site=row['import_start_arguments_site']+1)),
            ('snapshot-before-import',lambda row:row.update(snapshot_call_return=row['snapshot_call_return']+1)),
            ('unbound-postcall-store',lambda row:row.update(import_start_guard_return=row['import_start_guard_return']+1)),
            ('exec-start-before-import-success',lambda row:row.update(exec_start_arguments_site=row['exec_start_arguments_site']+1))):
            altered=dict(symbols);change(altered)
            reject(label,lambda:runtime.import_start_binding(*paths,altered),controls)
        def physical_reject(label,changed_symbols=None,changed_loads=None,changed_roots=None):
            reject(label,lambda:runtime.import_start_physical_views(
                symbols if changed_symbols is None else changed_symbols,
                physical['allocated_load_segments'] if changed_loads is None else changed_loads,
                physical['resident_roots'] if changed_roots is None else changed_roots),controls)
        for name in ('runtime_state','exec_fetch_context','exec_fetch_context_end','system_context',
            'system_context_end','state','state_end','bridge_context_end','saved','frame_bridge_context',
            'import_request','import_request_end'):
            changed=dict(symbols);changed[name]+=8
            physical_reject('root-layout-'+name,changed_symbols=changed)
        for name,size in (('boot',65536),('fault',16384),('syscall',262144),('irq',262144)):
            changed=dict(symbols);changed[name+'_stack']=symbols['runtime_state'];changed[name+'_top']=symbols['runtime_state']+size
            physical_reject('overlap-'+name+'-stack',changed_symbols=changed)
        changed=dict(symbols);changed['import_request']=symbols['runtime_state']+64
        changed['import_request_end']=changed['import_request']+107
        physical_reject('request-aliases-startup',changed_symbols=changed)
        for label,original_flags,new_flags in (('writable-load-executable',6,7),('query-load-permissions',5,4)):
            loads=[dict(row) for row in physical['allocated_load_segments']]
            for row in loads:
                if row['flags']==original_flags:row['flags']=new_flags
            physical_reject(label,changed_loads=loads)
        for name in ('exec_fetch_context','system_context','import_request'):
            roots=[dict(row) for row in physical['resident_roots']]
            for row in roots:
                if row['name']==name:row['end']+=1;row['bytes']+=1
            physical_reject('resident-extent-'+name,changed_roots=roots)
        roots=[dict(row) for row in physical['resident_roots']]
        roots.append(dict(name='import_start_startup',start=symbols['runtime_state'],
            end=symbols['state_end'],bytes=83120,kind='mutable'))
        physical_reject('added-overlapping-resident-root',changed_roots=roots)
        assert len(controls)==73
        assert owner.identity(args.runtime_report.resolve())==report['runtime_report']
        for key,path in zip(('linked','image'),paths,strict=True):
            assert owner.identity(path)==built['executable'][key]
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
            import_start_existing_objects_unchanged=87,
            predecessor_report=layer['preserved_paging_start_runtime_report'],
            import_start_binding=binding,physical_views=views,
            complete_caller_and_provider_text_binding=texts[0],boot_stack_proof=stack,
            original_images_and_sources_preserved=True,source_input=owner.identity(Path(__file__).resolve()),
            actual_guest_qualification_required=True)
    except BaseException as error:
        report.update(status='FAIL',error=repr(error));raise
    finally:
        owner.write_json(out/'report.json',report)
    print(json.dumps({key:report[key] for key in
        ('status','native_object_count','preserved_predecessor_objects','rejected_controls','qemu_boots')}))


if __name__=='__main__':
    main()
