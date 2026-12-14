#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind activation ownership, original terminal text, roots and full-width guards."""
from __future__ import annotations
import argparse,copy,json,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('Activation-start runtime proof requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import build_disk_init_runtime as runtime
import disk_init_activation_start_runtime_build_support as owner

def activation_start_layer(current):
    if current['schema']==owner.SCHEMA:return current
    receipt=current['preserved_activation_start_runtime_report'];raw=Path(receipt['path']).read_bytes()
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
    report=dict(schema='heptakernel.disk-init-activation-start-runtime-binding-test.v1',status='FAIL',
        native_executions=0,original_privileged_terminal_executions=0,qemu_boots=0,
        runtime_qualified=False,full_linux_acceptance='HOLD',
        runtime_report=owner.identity(args.runtime_report.resolve()),output=str(out))
    try:
        built=json.loads(args.runtime_report.read_bytes());runtime.verify_runtime(built)
        layer=activation_start_layer(built['native']);owner.verify_build(layer)
        predecessor=owner.read_preserved_runtime(layer);assert predecessor['linked_object_count']==90
        assert layer['linked_object_count']==91 and layer['object_sha256'][:90]==predecessor['object_sha256']
        assert layer['object_paths'][:90]==predecessor['object_paths']
        assert layer['ordinary_graph_sizes']==predecessor['ordinary_graph_sizes']
        assert layer['activation_start_ordinary_graphs_added']==0
        assert layer['activation_start_mixed_profile_native_gate_claimed'] is False
        assert layer['original_activation_terminal_native_metadata_present'] is False
        part=layer['activation_start'];owner.component.verify(part)
        assert owner.component.source_binding()['source']['sha256']=='20a1b479107148c6d68be6923790a8ec2139ca9df86af5f137b1a734655e063a'
        assert part['new_native_object_count']==1 and part['component_native_object_count']==3
        assert part['original_terminal_count']==2 and part['original_privileged_terminals_not_executed']
        assert part['linked_image_loaded_on_host'] is False and part['ordinary_graphs_added']==0
        terminal_bindings=owner.verify_coordinator(part,predecessor)
        assert terminal_bindings==layer['activation_start_terminal_bindings']
        physical=built['physical_binding'];symbols=physical['symbols']
        paths=[Path(built['executable'][key]['path']) for key in ('linked','image')]
        binding=runtime.activation_start_binding(*paths,symbols)
        assert binding==built['native_activation_start_binding']
        assert binding['root_bytes']==[32] and (binding['selector'],binding['selector_bits'])==(32,16)
        assert binding['status_bits']==binding['counter_bits']==64
        assert binding['provider_order']==[owner.component.IDT,owner.component.TSS]
        assert binding['short_circuit_on_idt_refusal'] and binding['counters_and_full_status_owned_by_hia']
        assert binding['assembly_activation_terminal_calls']==0 and binding['caller_contract']==6
        assert binding['original_terminal_native_abi_metadata_present'] is False
        strict=runtime.descriptor_start_activation_binding(*paths,symbols)
        assert strict==built['native_descriptor_start_activation_binding']
        assert strict['activation_export']==owner.EXPORT and strict['activation_result_bits']==64
        assert strict['all256_targets_bound_to_executable_labels']
        assert strict['original_bootstrap_gdt_and_idtr_pointer_bound']
        views=runtime.activation_start_physical_views(symbols,physical['allocated_load_segments'],physical['resident_roots'])
        assert views==physical['native_activation_start_containment'] and views['views']==physical['native_activation_start_views']
        assert views['observation_fields']==dict(idt_count=0,idt_status=8,tss_count=16,tss_status=24)
        assert views['all_four_active_stacks_excluded'] and views['new_resident_roots']==0
        assert views['observation_root']['name']=='activation_state' and views['observation_root']['bytes']==32
        assert views['idtr_root']['name']=='idt_ptr' and views['idtr_root']['bytes']==10
        assert views['observation_pt_load_flags']==6 and views['idtr_scalar']['pt_load_flags']==5
        assert not views['compiler_proves_physical_authority']
        context=built['native']['bootcall_image_inventory']
        assert context['native_objects']==[dict(path=p,object_sha256=h) for p,h in
            zip(built['native']['object_paths'],built['native']['object_sha256'],strict=True)]
        proof=owner.linked_binding(layer,*paths,bootcall_objects=context)
        assert proof['total_native_object_count']==91
        assert proof['explicit_image_native_object_count']==built['native']['linked_object_count']
        assert all(len(row['native'])==91 for row in proof['images'])
        assert proof['activation_start_original_terminal_native_metadata_present'] is False
        assert len(built['native_call_binding'])==len(runtime.CALLS)
        parsed=[runtime.elf(path.read_bytes()) for path in paths]
        controls=[]
        for name,change in (
            ('missing-predecessor',lambda x:x.pop('preserved_device_prepare_runtime_report')),
            ('predecessor-sha',lambda x:x['preserved_device_prepare_runtime_report'].update(sha256='0'*64)),
            ('predecessor-bytes',lambda x:x['preserved_device_prepare_runtime_report'].update(bytes=x['preserved_device_prepare_runtime_report']['bytes']+1)),
            ('predecessor-path',lambda x:x['preserved_device_prepare_runtime_report'].update(path=str(out/'wrong-report.json'))),
            ('embedded-predecessor',lambda x:x.update(preserved_device_prepare_runtime_native={})),
            ('predecessor-storage',lambda x:x.update(activation_start_predecessor_storage='unchecked-json'))):
            changed=dict(layer);changed['preserved_device_prepare_runtime_report']=dict(layer['preserved_device_prepare_runtime_report'])
            change(changed);reject(name,lambda:owner.read_preserved_runtime(changed),controls)
        for name,change in (
            ('omitted-transitive-source',lambda x:x['source_inputs'].pop('tools/bootcall_contract.py')),
            ('extra-source',lambda x:x['source_inputs'].update(
                {'tests/test_disk_init_activation_start_runtime_binding.py':owner.identity(Path(__file__).resolve())}))):
            changed=copy.deepcopy(part);change(changed)
            reject(name,lambda:owner.component.verify(changed),controls)
        for name in (owner.component.IDT,owner.component.TSS):
            for label,change in (
                ('terminal-hash',lambda row:row.update(object_sha256='0'*64)),
                ('terminal-source-hash',lambda row:row.update(source_sha256='0'*64)),
                ('terminal-alias-custody',lambda row:row.update(public_symbol_rename_only=False))):
                changed=copy.deepcopy(part);change(changed['terminals'][name])
                reject(name+'-'+label,lambda:owner.verify_coordinator(changed,predecessor),controls)
        for label,change in (
            ('omitted-runtime-helper-source',lambda row:row['source_inputs'].pop(str(ROOT/'tests/disk_init_bootcall_image_binding.py'))),
            ('forged-terminal-metadata',lambda row:row.update(original_activation_terminal_native_metadata_present=True))):
            changed=copy.deepcopy(layer);change(changed)
            reject(label,lambda:owner.verify_build(changed),controls)
        site=symbols['activation_arguments_site'];returned=symbols['activation_start_call_return']
        targets=[('observation-base',site+3),('observation-length',site+8),('observation-register',site+2),
            ('idtr-base',site+15),('idtr-register',site+14),('selector-value',site+20),
            ('selector-register',site+19),('owner-target',symbols['activation_start_call_site']+1),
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
                reject(str(image['bits'])+'-'+label,lambda:runtime.activation_start_binding(*pair,symbols),controls)
            composition=proof['bootcall_image_composition'][index]
            own_rows=[row for row in composition['native_text'] if
                set(row['exports']) & {owner.EXPORT,owner.component.IDT,owner.component.TSS}]
            assert len(own_rows)==3
            for row in own_rows:
                label='native-'+next(iter(row['exports']))
                target=corrupt(label,row['text_base'])
                reject(str(image['bits'])+'-'+label,lambda:owner.composition.linked_binding(
                    context,target,image_parser=owner.image_elf),controls)
            caller=next(row for row in own_rows if owner.EXPORT in row['exports'])
            assert [r['target'] for r in caller['relocations']]==[owner.component.IDT,owner.component.TSS]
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
            ('old-idt-direct-call',lambda s:s.update(idt_activate_call_site=s['activation_start_call_site'])),
            ('old-tss-direct-call',lambda s:s.update(tss_activate_call_site=s['activation_start_call_site'])),
            ('old-idt-count',lambda s:s.update(idt_activate_count_site=s['activation_arguments_site'])),
            ('gap-before-arguments',lambda s:s.update(activation_arguments_site=s['activation_arguments_site']+1)),
            ('unbound-postcall-store',lambda s:s.update(activation_start_guard_return=s['activation_start_guard_return']+7)),
            ('activation-before-descriptor-success',lambda s:s.update(descriptor_guard_return=s['descriptors_call_return'])),
            ('gap-before-rsp-observation',lambda s:s.update(memory_rsp_capture_site=s['memory_rsp_capture_site']+1))):
            altered=dict(symbols);change(altered)
            reject(label,lambda:runtime.activation_start_binding(*paths,altered),controls)
        def physical_reject(label,changed_symbols=None,changed_loads=None,changed_roots=None):
            reject(label,lambda:runtime.activation_start_physical_views(
                symbols if changed_symbols is None else changed_symbols,
                physical['allocated_load_segments'] if changed_loads is None else changed_loads,
                physical['resident_roots'] if changed_roots is None else changed_roots),controls)
        for name in ('activation_state','user_context','elf_pages_state','user_context_state','irq_top','idt_ptr','idt','tss'):
            changed=dict(symbols);changed[name]+=8
            physical_reject('root-layout-'+name,changed_symbols=changed)
        for name,size in (('boot',65536),('fault',16384),('syscall',262144),('irq',262144)):
            changed=dict(symbols);changed[name+'_stack']=symbols['activation_state']
            changed[name+'_top']=symbols['activation_state']+size
            physical_reject('overlap-'+name+'-stack',changed_symbols=changed)
        for label,old,new in (('observation-load-executable',6,7),('idtr-load-writable',5,7)):
            loads=[dict(row) for row in physical['allocated_load_segments']]
            for row in loads:
                if row['flags']==old:row['flags']=new
            physical_reject(label,changed_loads=loads)
        for name in ('activation_state','idt_ptr'):
            for label,change in (
                ('extent',lambda r:r.update(end=r['end']+1,bytes=r['bytes']+1)),
                ('kind',lambda r:r.update(kind='unproved'))):
                roots=[dict(row) for row in physical['resident_roots']]
                change(next(row for row in roots if row['name']==name))
                physical_reject('resident-'+name+'-'+label,changed_roots=roots)
        roots=[dict(row) for row in physical['resident_roots']]
        roots.append(dict(name='activation_start_observation',start=symbols['activation_state'],
            end=symbols['activation_state']+32,bytes=32,kind='mutable'))
        physical_reject('added-overlapping-root',changed_roots=roots)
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
            owned_native_prefix=91,preserved_predecessor_objects=90,original_terminal_objects=2,
            ordinary_graphs_added=0,mixed_profile_native_gate_claimed=False,
            original_terminal_native_abi_metadata_present=False,
            predecessor_report=layer['preserved_device_prepare_runtime_report'],
            activation_start_binding=binding,normal_descriptor_and_activation_binding=strict,
            physical_views=views,linked_native_binding=proof,boot_stack_proof=stack,
            original_images_and_sources_preserved=True,source_input=owner.identity(Path(__file__).resolve()))
    except BaseException as error:report.update(status='FAIL',error=repr(error));raise
    finally:owner.write_json(out/'report.json',report)
    print(json.dumps({k:report[k] for k in ('status','owned_native_prefix','preserved_predecessor_objects','rejected_controls','qemu_boots')}))
if __name__=='__main__':main()
