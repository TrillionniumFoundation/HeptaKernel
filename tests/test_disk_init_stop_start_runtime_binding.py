#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind fail-stop ownership, original terminal text, roots and full-width guards."""
from __future__ import annotations
import argparse,copy,json,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('Stop-start runtime proof requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import build_disk_init_runtime as runtime
import disk_init_stop_start_runtime_build_support as owner

def stop_start_layer(current):
    if current['schema']==owner.SCHEMA:return current
    receipt=current['preserved_stop_start_runtime_report'];raw=Path(receipt['path']).read_bytes()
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
    report=dict(schema='heptakernel.disk-init-stop-start-runtime-binding-test.v1',status='FAIL',
        native_executions=0,original_privileged_terminal_executions=0,qemu_boots=0,
        runtime_qualified=False,full_linux_acceptance='HOLD',
        runtime_report=owner.identity(args.runtime_report.resolve()),output=str(out))
    try:
        built=json.loads(args.runtime_report.read_bytes());runtime.verify_runtime(built)
        layer=stop_start_layer(built['native']);owner.verify_build(layer)
        predecessor=owner.read_preserved_runtime(layer);assert predecessor['linked_object_count']==92
        assert layer['linked_object_count']==93 and layer['object_sha256'][:92]==predecessor['object_sha256']
        assert layer['object_paths'][:92]==predecessor['object_paths']
        assert layer['ordinary_graph_sizes']==predecessor['ordinary_graph_sizes']
        assert layer['stop_start_ordinary_graphs_added']==0
        assert layer['stop_start_mixed_profile_native_gate_claimed'] is False
        assert layer['original_stop_terminal_native_metadata_present'] is False
        part=layer['stop_start'];owner.component.verify(part)
        assert owner.component.source_binding()['source']['sha256']=='4739d39e0e54bb90c9179f19180eaf910c423f3b4d0a7cc49a308391ed5311fe'
        assert part['new_native_object_count']==1 and part['component_native_object_count']==2
        assert part['original_terminal_count']==1 and part['original_privileged_terminals_not_executed']
        assert part['linked_image_loaded_on_host'] is False and part['ordinary_graphs_added']==0
        terminal_bindings=owner.verify_coordinator(part,predecessor)
        assert terminal_bindings==layer['stop_start_terminal_bindings']
        physical=built['physical_binding'];symbols=physical['symbols']
        paths=[Path(built['executable'][key]['path']) for key in ('linked','image')]
        binding=runtime.stop_start_binding(*paths,symbols)
        assert binding==built['native_stop_start_binding']
        assert binding['root_bytes']==[512,16]
        assert binding['provider_export']==owner.component.REPORT
        assert binding['phase_bits']==binding['status_bits']==binding['native_result_bits']==64
        assert binding['status_argument_register']=='r8'
        assert binding['diagnostic_publications_owned_by_hia'] and not binding['assembly_fatal_diagnostic_publications']
        assert binding['assembly_stop_report_calls']==0 and binding['caller_contract']==6
        assert binding['original_terminal_native_abi_metadata_present'] is False
        assert binding['original_status_preserved_before_call'] and binding['provider_result_kept_separate_from_original_status']
        assert binding['interrupts_disabled_before_call'] and binding['call_stack_alignment']==16
        assert binding['original_rsp_and_r12_restored'] and binding['every_native_result_leads_to_halt']
        assert binding['boot_and_fault_stack_proofs_required']
        assert runtime.stop_report_binding(*paths,symbols)==binding==built['native_stop_report_binding']
        views=runtime.stop_start_physical_views(symbols,physical['allocated_load_segments'],physical['resident_roots'])
        assert views==physical['native_stop_start_containment'] and views['views']==physical['native_stop_start_views']
        assert views['runtime_fields']==dict(phase_preserved=16,fatal_status=24,stopped=120)
        assert views['runtime_preserved_regions']==[[0,24],[32,88],[128,384]] and views['preserved_runtime_bytes']==496
        assert views['observation_fields']==dict(report_count=0,report_status=8)
        assert views['all_four_active_stacks_excluded'] and views['new_resident_roots']==0
        assert views['runtime_root']['name']=='exec_fetch_context' and views['runtime_root']['bytes']==512
        assert views['observation_root']['name']=='stop_report_state' and views['observation_root']['bytes']==16
        assert views['pt_load_flags']==6 and views['roots_pairwise_disjoint']
        assert not views['compiler_proves_physical_authority']
        assert len(predecessor['bootcall_image_inventory']['bootcall_objects'])==2
        assert len(layer['bootcall_image_inventory']['bootcall_objects'])==3
        context=built['native']['bootcall_image_inventory']
        assert context['native_objects']==[dict(path=p,object_sha256=h) for p,h in
            zip(built['native']['object_paths'],built['native']['object_sha256'],strict=True)]
        proof=owner.linked_binding(layer,*paths,bootcall_objects=context)
        assert proof['total_native_object_count']==93
        assert proof['explicit_image_native_object_count']==built['native']['linked_object_count']
        assert all(len(row['native'])==93 for row in proof['images'])
        assert proof['stop_start_original_terminal_native_metadata_present'] is False
        assert len(built['native_call_binding'])==len(runtime.CALLS)
        parsed=[runtime.elf(path.read_bytes()) for path in paths]
        controls=[]
        for name,change in (
            ('missing-predecessor',lambda x:x.pop('preserved_paging_activate_runtime_report')),
            ('predecessor-sha',lambda x:x['preserved_paging_activate_runtime_report'].update(sha256='0'*64)),
            ('predecessor-bytes',lambda x:x['preserved_paging_activate_runtime_report'].update(bytes=x['preserved_paging_activate_runtime_report']['bytes']+1)),
            ('predecessor-path',lambda x:x['preserved_paging_activate_runtime_report'].update(path=str(out/'wrong-report.json'))),
            ('embedded-predecessor',lambda x:x.update(preserved_paging_activate_runtime_native={})),
            ('predecessor-storage',lambda x:x.update(stop_start_predecessor_storage='unchecked-json'))):
            changed=dict(layer);changed['preserved_paging_activate_runtime_report']=dict(layer['preserved_paging_activate_runtime_report'])
            change(changed);reject(name,lambda:owner.read_preserved_runtime(changed),controls)
        for name,change in (
            ('omitted-transitive-source',lambda x:x['source_inputs'].pop('tools/bootcall_contract.py')),
            ('extra-source',lambda x:x['source_inputs'].update(
                {'tests/test_disk_init_stop_start_runtime_binding.py':owner.identity(Path(__file__).resolve())}))):
            changed=copy.deepcopy(part);change(changed)
            reject(name,lambda:owner.component.verify(changed),controls)
        for name in (owner.component.REPORT,):
            for label,change in (
                ('terminal-hash',lambda row:row.update(object_sha256='0'*64)),
                ('terminal-source-hash',lambda row:row.update(source_sha256='0'*64)),
                ('terminal-alias-custody',lambda row:row.update(public_symbol_rename_only=False))):
                changed=copy.deepcopy(part);change(changed['terminals'][name])
                reject(name+'-'+label,lambda:owner.verify_coordinator(changed,predecessor),controls)
        for label,change in (
            ('omitted-runtime-helper-source',lambda row:row['source_inputs'].pop(str(ROOT/'tests/disk_init_bootcall_image_binding.py'))),
            ('forged-terminal-metadata',lambda row:row.update(original_stop_terminal_native_metadata_present=True))):
            changed=copy.deepcopy(layer);change(changed)
            reject(label,lambda:owner.verify_build(changed),controls)
        site=symbols['stop_start_arguments_site'];returned=symbols['stop_report_call_return']
        stack_site=symbols['stop_report_arguments_site'];halt=symbols['halt_forever']
        targets=[('disable-interrupts',symbols['fatal_status'],1),
            ('save-r12',stack_site+1,1),('snapshot-rsp',stack_site+4,1),('align-rsp',stack_site+8,1),
            ('status-width',site,8),('status-register',site+2,1),
            ('runtime-base',site+6,1),('runtime-register',site+5,1),('runtime-length',site+11,1),
            ('observation-base',site+18,1),('observation-register',site+17,1),('observation-length',site+23,1),
            ('owner-target',symbols['stop_report_call_site']+1,1),
            ('restore-width',returned,8),('restore-rsp-register',returned+2,1),('restore-r12',returned+4,1),
            ('halt-disables-interrupts',halt,1),('halt-instruction',halt+1,1),
            ('halt-loop-opcode',halt+2,1),('halt-loop-displacement',halt+3,1)]
        for index,(path,image) in enumerate(zip(paths,parsed,strict=True)):
            original=path.read_bytes();text=image['sections']['.text']
            def corrupt(label,address,section_name='.text',mask=1):
                section=image['sections'][section_name]
                raw=bytearray(original);offset=section['offset']+address-section['address']
                assert section['offset']<=offset<section['offset']+section['size']
                raw[offset]^=mask;target=out/(str(image['bits'])+'-'+label+'.elf')
                target.write_bytes(raw);return target
            for label,address,mask in targets:
                target=corrupt(label,address,mask=mask);pair=list(paths);pair[index]=target
                reject(str(image['bits'])+'-'+label,lambda:runtime.stop_start_binding(*pair,symbols),controls)
            composition=proof['bootcall_image_composition'][index]
            own_rows=[row for row in composition['native_text'] if
                set(row['exports']) & {owner.EXPORT,owner.component.REPORT}]
            assert len(own_rows)==2
            for row in own_rows:
                label='native-'+next(iter(row['exports']))
                target=corrupt(label,row['text_base'])
                reject(str(image['bits'])+'-'+label,lambda:owner.composition.linked_binding(
                    context,target,image_parser=owner.image_elf),controls)
            caller=next(row for row in own_rows if owner.EXPORT in row['exports'])
            assert [r['target'] for r in caller['relocations']]==[owner.component.REPORT]
            for call in caller['relocations']:
                label='relocation-'+call['target'];target=corrupt(label,caller['text_base']+call['offset'])
                reject(str(image['bits'])+'-'+label,lambda:owner.composition.linked_binding(
                    context,target,image_parser=owner.image_elf),controls)
            metadata=image['sections']['.hia.babi']
            own_metadata=next(row for row in composition['metadata_layout'] if row['path']==part['caller']['path'])
            for label,offset in (('metadata-magic',0),('metadata-contract',24),('metadata-last-byte',own_metadata['bytes']-1)):
                target=corrupt(label,metadata['address']+own_metadata['offset']+offset,'.hia.babi')
                reject(str(image['bits'])+'-'+label,lambda:owner.composition.linked_binding(
                    context,target,image_parser=owner.image_elf),controls)
        for label,change in (
            ('old-report-count',lambda s:s.update(stop_report_count_site=s['stop_report_arguments_site'])),
            ('old-fatal-status-store',lambda s:s.update(stop_status_store_site=s['fatal_status'])),
            ('old-stopped-store',lambda s:s.update(stop_stopped_store_site=s['fatal_status'])),
            ('gap-before-stack-envelope',lambda s:s.update(stop_report_arguments_site=s['stop_report_arguments_site']+1)),
            ('gap-before-arguments',lambda s:s.update(stop_start_arguments_site=s['stop_start_arguments_site']+1)),
            ('unbound-postcall-store',lambda s:s.update(stop_report_restore_return=s['stop_report_restore_return']+7)),
            ('halt-before-restore',lambda s:s.update(halt_forever=s['halt_forever']-1)),
            ('wrong-call-return',lambda s:s.update(stop_report_call_return=s['stop_report_call_return']+1))):
            altered=dict(symbols);change(altered)
            reject(label,lambda:runtime.stop_start_binding(*paths,altered),controls)
        def physical_reject(label,changed_symbols=None,changed_loads=None,changed_roots=None):
            reject(label,lambda:runtime.stop_start_physical_views(
                symbols if changed_symbols is None else changed_symbols,
                physical['allocated_load_segments'] if changed_loads is None else changed_loads,
                physical['resident_roots'] if changed_roots is None else changed_roots),controls)
        for name in ('runtime_state','exec_fetch_context','exec_fetch_context_end','boot_request',
                'stop_report_state','user_context','pic_mask_state','descriptor_state','irq_top'):
            changed=dict(symbols);changed[name]+=8
            physical_reject('root-layout-'+name,changed_symbols=changed)
        for name,size in (('boot',65536),('fault',16384),('syscall',262144),('irq',262144)):
            for root in ('runtime_state','stop_report_state'):
                changed=dict(symbols);changed[name+'_stack']=symbols[root];changed[name+'_top']=symbols[root]+size
                physical_reject('overlap-'+name+'-stack-with-'+root,changed_symbols=changed)
        loads=[dict(row) for row in physical['allocated_load_segments']]
        for row in loads:
            if row['flags']==6:row['flags']=7
        physical_reject('mutable-load-executable',changed_loads=loads)
        for name in ('exec_fetch_context','stop_report_state'):
            for label,change in (
                ('extent',lambda r:r.update(end=r['end']+1,bytes=r['bytes']+1)),
                ('kind',lambda r:r.update(kind='unproved'))):
                roots=[dict(row) for row in physical['resident_roots']]
                change(next(row for row in roots if row['name']==name))
                physical_reject('resident-'+name+'-'+label,changed_roots=roots)
        for name,root,size in (('stop_start_runtime','runtime_state',512),('stop_start_observation','stop_report_state',16)):
            roots=[dict(row) for row in physical['resident_roots']]
            roots.append(dict(name=name,start=symbols[root],end=symbols[root]+size,bytes=size,kind='mutable'))
            physical_reject('added-overlapping-root-'+name,changed_roots=roots)
        assert len(controls)==97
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
        fault=runtime.fault_stack.prove(built['executable'],physical)
        assert fault==built['fault_stack_proof'] and fault['fatal_path_kind']=='hia-stop-start-v1'
        assert fault['configured_stack_bytes']==fault['evaluated_stack_bytes']==16384
        assert fault['initial_stack_bytes']==176 and fault['original_stop_report_reachable']
        assert (fault['minimum_capacity_multiple'],fault['additional_reserve_bytes'])==(3,4096)
        assert fault['required_stack_bytes']<=16384
        assert fault['fatal_root_call']['target_name']==owner.EXPORT
        report.update(status='PASS',rejected_controls=len(controls),controls=controls,
            owned_native_prefix=93,preserved_predecessor_objects=92,original_terminal_objects=1,
            ordinary_graphs_added=0,mixed_profile_native_gate_claimed=False,
            original_terminal_native_abi_metadata_present=False,
            predecessor_report=layer['preserved_paging_activate_runtime_report'],
            stop_start_binding=binding,
            physical_views=views,linked_native_binding=proof,boot_stack_proof=stack,
            fault_stack_bytes=16384,fault_stack_proof=fault,independent_fault_stack_proof_recomputed=True,
            original_images_and_sources_preserved=True,source_input=owner.identity(Path(__file__).resolve()))
    except BaseException as error:report.update(status='FAIL',error=repr(error));raise
    finally:owner.write_json(out/'report.json',report)
    print(json.dumps({k:report[k] for k in ('status','owned_native_prefix','preserved_predecessor_objects','rejected_controls','qemu_boots')}))
if __name__=='__main__':main()
