#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind paging activation ownership, original terminal text, roots and full-width guards."""
from __future__ import annotations
import argparse,copy,json,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('Paging-activate runtime proof requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import build_disk_init_runtime as runtime
import disk_init_paging_activate_runtime_build_support as owner

def paging_activate_layer(current):
    if current['schema']==owner.SCHEMA:return current
    receipt=current['preserved_paging_activate_runtime_report'];raw=Path(receipt['path']).read_bytes()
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
    report=dict(schema='heptakernel.disk-init-paging-activate-runtime-binding-test.v1',status='FAIL',
        native_executions=0,original_privileged_terminal_executions=0,qemu_boots=0,
        runtime_qualified=False,full_linux_acceptance='HOLD',
        runtime_report=owner.identity(args.runtime_report.resolve()),output=str(out))
    try:
        built=json.loads(args.runtime_report.read_bytes());runtime.verify_runtime(built)
        layer=paging_activate_layer(built['native']);owner.verify_build(layer)
        predecessor=owner.read_preserved_runtime(layer);assert predecessor['linked_object_count']==91
        assert layer['linked_object_count']==92 and layer['object_sha256'][:91]==predecessor['object_sha256']
        assert layer['object_paths'][:91]==predecessor['object_paths']
        assert layer['ordinary_graph_sizes']==predecessor['ordinary_graph_sizes']
        assert len(predecessor['bootcall_image_inventory']['bootcall_objects'])==1
        assert len(layer['bootcall_image_inventory']['bootcall_objects'])==2
        assert layer['paging_activate_ordinary_graphs_added']==0
        assert layer['paging_activate_mixed_profile_native_gate_claimed'] is False
        assert layer['original_paging_activation_terminal_native_metadata_present'] is False
        part=layer['paging_activate'];owner.component.verify(part)
        assert owner.component.source_binding()['source']['sha256']=='809d3c68b1814af514e71def086e06d16b8f147747bcb98f6cf4a8c15eea1dbc'
        assert part['new_native_object_count']==1 and part['component_native_object_count']==3
        assert part['original_terminal_count']==2 and part['original_privileged_terminals_not_executed']
        assert part['linked_image_loaded_on_host'] is False and part['ordinary_graphs_added']==0
        terminal_bindings=owner.verify_coordinator(part,predecessor)
        assert terminal_bindings==layer['paging_activate_terminal_bindings']
        physical=built['physical_binding'];symbols=physical['symbols']
        paths=[Path(built['executable'][key]['path']) for key in ('linked','image')]
        binding=runtime.paging_activate_binding(*paths,symbols)
        assert binding==built['native_paging_activate_binding']
        assert binding['root_bytes']==[32]
        assert binding['scalar_arguments']==dict(expected=symbols['pml4'],candidate=symbols['pml4'],physical_bits=32)
        assert binding['status_bits']==binding['counter_bits']==64
        assert binding['provider_order']==[owner.component.RELOAD,owner.component.PIC]
        assert binding['short_circuit_on_reload_refusal'] and binding['counters_and_full_status_owned_by_hia']
        assert binding['assembly_paging_activation_terminal_calls']==0 and binding['caller_contract']==6
        assert binding['original_terminal_native_abi_metadata_present'] is False
        strict=runtime.paging_binding(*paths,symbols)
        assert strict==built['native_paging_binding']
        assert strict['paging_activation_export']==owner.EXPORT and strict['cr3_reload_result_bits']==64
        assert strict['fixed_header_matches_actual_physical_roots']
        assert strict['all_user_physical_pages_from_original_native_claim_receipt']
        assert runtime.pic_binding(*paths,symbols)==built['native_pic_mask_binding']
        assert runtime.device_prepare_prerequisite_binding(*paths,symbols)==built['native_device_prepare_prerequisite_binding']
        paging_transport=runtime.paging_start_binding(*paths,symbols)
        memory_transport=runtime.memory_start_binding(*paths,symbols)
        boot_policy=runtime.boot_policy_binding(*paths,symbols)
        views=runtime.paging_activate_physical_views(symbols,physical['allocated_load_segments'],physical['resident_roots'])
        assert views==physical['native_paging_activate_containment'] and views['views']==physical['native_paging_activate_views']
        assert views['observation_fields']==dict(reload_count=0,reload_status=8,pic_count=16,pic_status=24)
        assert views['all_four_active_stacks_excluded'] and views['new_resident_roots']==0
        assert [r['name'] for r in views['observation_roots']]==['paging_reload_state','pic_mask_state']
        assert [r['bytes'] for r in views['observation_roots']]==[16,16]
        assert views['paging_root']['name']=='pml4' and views['paging_root']['bytes']==24576
        assert views['observation_pt_load_flags']==views['paging_pt_load_flags']==6
        assert views['scalar_arguments']==binding['scalar_arguments']
        assert not views['compiler_proves_physical_authority']
        context=built['native']['bootcall_image_inventory']
        assert context['native_objects']==[dict(path=p,object_sha256=h) for p,h in
            zip(built['native']['object_paths'],built['native']['object_sha256'],strict=True)]
        proof=owner.linked_binding(layer,*paths,bootcall_objects=context)
        assert proof['total_native_object_count']==92
        assert proof['explicit_image_native_object_count']==built['native']['linked_object_count']
        assert all(len(row['native'])==92 for row in proof['images'])
        assert proof['paging_activate_original_terminal_native_metadata_present'] is False
        assert len(built['native_call_binding'])==len(runtime.CALLS)
        parsed=[runtime.elf(path.read_bytes()) for path in paths]
        controls=[]
        for name,change in (
            ('missing-predecessor',lambda x:x.pop('preserved_activation_start_runtime_report')),
            ('predecessor-sha',lambda x:x['preserved_activation_start_runtime_report'].update(sha256='0'*64)),
            ('predecessor-bytes',lambda x:x['preserved_activation_start_runtime_report'].update(bytes=x['preserved_activation_start_runtime_report']['bytes']+1)),
            ('predecessor-path',lambda x:x['preserved_activation_start_runtime_report'].update(path=str(out/'wrong-report.json'))),
            ('embedded-predecessor',lambda x:x.update(preserved_activation_start_runtime_native={})),
            ('predecessor-storage',lambda x:x.update(paging_activate_predecessor_storage='unchecked-json'))):
            changed=dict(layer);changed['preserved_activation_start_runtime_report']=dict(layer['preserved_activation_start_runtime_report'])
            change(changed);reject(name,lambda:owner.read_preserved_runtime(changed),controls)
        for name,change in (
            ('omitted-transitive-source',lambda x:x['source_inputs'].pop('tools/bootcall_contract.py')),
            ('extra-source',lambda x:x['source_inputs'].update(
                {'tests/test_disk_init_paging_activate_runtime_binding.py':owner.identity(Path(__file__).resolve())}))):
            changed=copy.deepcopy(part);change(changed)
            reject(name,lambda:owner.component.verify(changed),controls)
        for name in (owner.component.RELOAD,owner.component.PIC):
            for label,change in (
                ('terminal-hash',lambda row:row.update(object_sha256='0'*64)),
                ('terminal-source-hash',lambda row:row.update(source_sha256='0'*64)),
                ('terminal-alias-custody',lambda row:row.update(public_symbol_rename_only=False))):
                changed=copy.deepcopy(part);change(changed['terminals'][name])
                reject(name+'-'+label,lambda:owner.verify_coordinator(changed,predecessor),controls)
        for label,change in (
            ('omitted-runtime-helper-source',lambda row:row['source_inputs'].pop(str(ROOT/'tests/disk_init_bootcall_image_binding.py'))),
            ('forged-terminal-metadata',lambda row:row.update(original_paging_activation_terminal_native_metadata_present=True))):
            changed=copy.deepcopy(layer);change(changed)
            reject(label,lambda:owner.verify_build(changed),controls)
        site=symbols['paging_activate_arguments_site'];returned=symbols['paging_activate_call_return']
        targets=[('observation-base',site+3),('observation-length',site+8),('observation-register',site+2),
            ('expected-base',site+15),('expected-register',site+14),
            ('candidate-base',site+22),('candidate-register',site+21),
            ('physical-width',site+28),('physical-width-register',site+27),
            ('owner-target',symbols['paging_activate_call_site']+1),
            ('status-width',returned),('refusal-branch',returned+4)]
        for index,(path,image) in enumerate(zip(paths,parsed,strict=True)):
            original=path.read_bytes();text=image['sections']['.text']
            def corrupt(label,address,section_name='.text'):
                section=image['sections'][section_name]
                raw=bytearray(original);offset=section['offset']+address-section['address']
                assert section['offset']<=offset<section['offset']+section['size']
                raw[offset]^=1;target=out/(str(image['bits'])+'-'+label+'.elf')
                target.write_bytes(raw);return target
            for label,address in targets:
                target=corrupt(label,address);pair=list(paths);pair[index]=target
                assert runtime.paging_start_binding(*pair,symbols)==paging_transport
                assert runtime.memory_start_binding(*pair,symbols)==memory_transport
                assert runtime.boot_policy_binding(*pair,symbols)==boot_policy
                reject(str(image['bits'])+'-'+label,lambda:runtime.paging_activate_binding(*pair,symbols),controls)
            composition=proof['bootcall_image_composition'][index]
            own_rows=[row for row in composition['native_text'] if
                set(row['exports']) & {owner.EXPORT,owner.component.RELOAD,owner.component.PIC}]
            assert len(own_rows)==3
            for row in own_rows:
                label='native-'+next(iter(row['exports']))
                target=corrupt(label,row['text_base'])
                reject(str(image['bits'])+'-'+label,lambda:owner.composition.linked_binding(
                    context,target,image_parser=owner.image_elf),controls)
            caller=next(row for row in own_rows if owner.EXPORT in row['exports'])
            assert [r['target'] for r in caller['relocations']]==[owner.component.RELOAD,owner.component.PIC]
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
            ('old-reload-direct-call',lambda s:s.update(paging_reload_call_site=s['paging_activate_call_site'])),
            ('old-pic-direct-call',lambda s:s.update(pic_mask_call_site=s['paging_activate_call_site'])),
            ('old-reload-count',lambda s:s.update(paging_reload_count_site=s['paging_activate_arguments_site'])),
            ('gap-before-arguments',lambda s:s.update(paging_activate_arguments_site=s['paging_activate_arguments_site']+1)),
            ('unbound-postcall-store',lambda s:s.update(paging_activate_guard_return=s['paging_activate_guard_return']+7)),
            ('activation-before-paging-success',lambda s:s.update(paging_call_return=s['paging_activate_arguments_site'])),
            ('gap-before-device-preparation',lambda s:s.update(device_prepare_arguments_site=s['device_prepare_arguments_site']+1))):
            altered=dict(symbols);change(altered)
            reject(label,lambda:runtime.paging_activate_binding(*paths,altered),controls)
        def physical_reject(label,changed_symbols=None,changed_loads=None,changed_roots=None):
            reject(label,lambda:runtime.paging_activate_physical_views(
                symbols if changed_symbols is None else changed_symbols,
                physical['allocated_load_segments'] if changed_loads is None else changed_loads,
                physical['resident_roots'] if changed_roots is None else changed_roots),controls)
        for name in ('paging_reload_state','user_context','paging_receipt','pic_mask_state','stop_report_state','irq_top','pml4','boot_request','boot_stack'):
            changed=dict(symbols);changed[name]+=8
            physical_reject('root-layout-'+name,changed_symbols=changed)
        for name,size in (('boot',65536),('fault',16384),('syscall',262144),('irq',262144)):
            changed=dict(symbols);changed[name+'_stack']=symbols['paging_reload_state']
            changed[name+'_top']=symbols['paging_reload_state']+size
            physical_reject('overlap-'+name+'-stack',changed_symbols=changed)
        for label,old,new in (('observation-and-paging-load-executable',6,7),):
            loads=[dict(row) for row in physical['allocated_load_segments']]
            for row in loads:
                if row['flags']==old:row['flags']=new
            physical_reject(label,changed_loads=loads)
        for name in ('paging_reload_state','pic_mask_state','pml4'):
            for label,change in (
                ('extent',lambda r:r.update(end=r['end']+1,bytes=r['bytes']+1)),
                ('kind',lambda r:r.update(kind='unproved'))):
                roots=[dict(row) for row in physical['resident_roots']]
                change(next(row for row in roots if row['name']==name))
                physical_reject('resident-'+name+'-'+label,changed_roots=roots)
        roots=[dict(row) for row in physical['resident_roots']]
        roots.append(dict(name='paging_activate_observation',start=symbols['paging_reload_state'],
            end=symbols['paging_reload_state']+32,bytes=32,kind='mutable'))
        physical_reject('added-overlapping-root',changed_roots=roots)
        assert len(controls)==84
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
            owned_native_prefix=92,preserved_predecessor_objects=91,original_terminal_objects=2,
            ordinary_graphs_added=0,mixed_profile_native_gate_claimed=False,
            original_terminal_native_abi_metadata_present=False,
            predecessor_report=layer['preserved_activation_start_runtime_report'],
            paging_activate_binding=binding,normal_paging_and_activation_binding=strict,
            physical_views=views,linked_native_binding=proof,boot_stack_proof=stack,
            changed_arguments_preserve_older_narrow_bindings=True,normal_activation_binding_remains_mandatory=True,
            original_images_and_sources_preserved=True,source_input=owner.identity(Path(__file__).resolve()))
    except BaseException as error:report.update(status='FAIL',error=repr(error));raise
    finally:owner.write_json(out/'report.json',report)
    print(json.dumps({k:report[k] for k in ('status','owned_native_prefix','preserved_predecessor_objects','rejected_controls','qemu_boots')}))
if __name__=='__main__':main()
