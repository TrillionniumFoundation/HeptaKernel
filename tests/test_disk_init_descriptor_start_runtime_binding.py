#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Reject changed descriptor roots, activation bytes, native text and custody."""
from __future__ import annotations
import argparse,copy,json,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('Descriptor-start runtime proof requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import build_disk_init_runtime as runtime
import disk_init_descriptor_start_runtime_build_support as owner

def descriptor_start_layer(current):
    if current['schema']==owner.SCHEMA:return current
    receipt=current['preserved_descriptor_start_runtime_report'];raw=Path(receipt['path']).read_bytes()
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
    report=dict(schema='heptakernel.disk-init-descriptor-start-runtime-binding-test.v1',status='FAIL',
        native_executions=0,qemu_boots=0,runtime_qualified=False,full_linux_acceptance='HOLD',
        runtime_report=owner.identity(args.runtime_report.resolve()),output=str(out))
    try:
        built=json.loads(args.runtime_report.read_bytes());runtime.verify_runtime(built)
        layer=descriptor_start_layer(built['native']);owner.verify_build(layer)
        assert layer['schema']==owner.SCHEMA and layer['linked_object_count']==89
        predecessor=owner.read_preserved_runtime(layer);assert predecessor['linked_object_count']==88
        assert layer['object_sha256'][:88]==predecessor['object_sha256']
        assert layer['object_paths'][:88]==predecessor['object_paths']
        assert layer['ordinary_graph_sizes']==predecessor['ordinary_graph_sizes']+[2]
        part=layer['descriptor_start'];gate=part['graph']['prelink']
        assert (gate['objects'],gate['records'],gate['relocations'],gate['object_capacity'],gate['code'])==(2,3,1,24,0)
        original_provider=predecessor['boot_policy']['descriptor_native']
        assert original_provider['object_sha256']==part['providers'][owner.component.PROVIDER]['object_sha256']
        assert predecessor['object_paths'].count(original_provider['path'])==1
        assert owner.component.source_binding()['provider_source']['sha256']=='1dd267b16fce3f7b604ee240e32b2baca8e94f9a18c865ff7367f7a7e4c3bf9c'
        physical=built['physical_binding'];symbols=physical['symbols']
        paths=[Path(built['executable'][key]['path']) for key in ('linked','image')]
        binding=runtime.descriptor_start_binding(*paths,symbols)
        assert binding==built['native_descriptor_start_binding']
        assert binding['root_bytes']==[2128,184320,16] and binding['provider_root_bytes']==[2128,4200,72]
        assert (binding['tables_offset'],binding['gdt_offset'],binding['counter_offset'],binding['status_offset'])==(151552,0,0,8)
        assert binding['provider_status_bits']==32 and binding['coordinator_status_bits']==64
        assert not binding['assembly_count_or_status_publications'] and not binding['phase_publication_owned_by_caller']
        assert binding['idt_tss_activation_after_success'] and binding['strict_descriptor_request_and_activation_binding_required']
        strict=runtime.descriptor_start_activation_binding(*paths,symbols)
        assert strict==built['native_descriptor_start_activation_binding']
        assert strict==built['native_boot_policy_binding']['descriptors'] and strict['coordinator_export']==owner.EXPORT
        assert strict['all256_targets_bound_to_executable_labels'] and strict['bootstrap_gdt_bytes']==72
        assert strict['original_bootstrap_gdt_and_idtr_pointer_bound'] and strict['activation_result_bits']==64
        assert strict['invocation_count_and_status_owned_by_hia'] and not strict['atomic_live_update_claimed']
        views=runtime.descriptor_start_physical_views(symbols,physical['allocated_load_segments'],physical['resident_roots'])
        assert views==physical['native_descriptor_start_containment'] and views['views']==physical['native_descriptor_start_views']
        assert views['provider_regions']==dict(request=[0,2128],tables=[151552,4200],gdt=[0,72])
        assert views['startup_preserved_regions']==[[72,151480],[155752,28568]]
        assert views['all_four_active_stacks_excluded'] and views['new_resident_roots']==0
        assert views['observation_root']['name']=='descriptor_state' and views['request_root']['bytes']==2128
        assert views['retained_boot_request_subaggregate_bytes']==184240
        for new,old in zip(views['provider_views'],physical['native_descriptor_views'],strict=True):
            assert all(new[key]==old[key] for key in ('name','address','bytes'))
        assert runtime.physical_binding(paths[0])==physical
        parsed=[runtime.elf(path.read_bytes()) for path in paths]
        texts=[owner.descriptor_start_graph_text_binding(layer,image) for image in parsed]
        assert texts[0]==texts[1] and len(texts[0])==2
        controls=[]
        for name,change in (
            ('missing-predecessor',lambda x:x.pop('preserved_import_start_runtime_report')),
            ('predecessor-sha',lambda x:x['preserved_import_start_runtime_report'].update(sha256='0'*64)),
            ('predecessor-bytes',lambda x:x['preserved_import_start_runtime_report'].update(bytes=x['preserved_import_start_runtime_report']['bytes']+1)),
            ('predecessor-path',lambda x:x['preserved_import_start_runtime_report'].update(path=str(out/'wrong-report.json'))),
            ('embedded-predecessor',lambda x:x.update(preserved_import_start_runtime_native={})),
            ('predecessor-storage',lambda x:x.update(descriptor_start_predecessor_storage='unchecked-json'))):
            changed=dict(layer);changed['preserved_import_start_runtime_report']=dict(layer['preserved_import_start_runtime_report'])
            change(changed);reject(name,lambda:owner.read_preserved_runtime(changed),controls)
        for name,change in (
            ('omitted-transitive-source',lambda x:x['source_inputs'].pop('tests/disk_init_memory_build_support.py')),
            ('extra-source',lambda x:x['source_inputs'].update(
                {'tests/test_disk_init_descriptor_start_runtime_binding.py':owner.identity(Path(__file__).resolve())}))):
            changed=copy.deepcopy(part);change(changed)
            reject(name,lambda:owner.component.verify(changed),controls)
        site=symbols['descriptor_arguments_site'];returned=symbols['descriptors_call_return']
        targets=[('active-stack-base',symbols['descriptor_stack_site']+3),
            ('request-base',site+3),('request-length',site+8),
            ('startup-base',site+15),('startup-length',site+20),
            ('observation-base',site+27),('observation-length',site+33),
            ('coordinator-target',symbols['descriptors_call_site']+1),
            ('status-width',returned),('refusal-branch',returned+4)]
        activation_site=symbols['activation_arguments_site']
        activation_return=symbols['activation_start_call_return']
        activation_targets=[('activation-observation-base',activation_site+3),
            ('activation-observation-length',activation_site+8),
            ('activation-observation-register',activation_site+2),
            ('idt-pointer-argument',activation_site+15),
            ('idt-pointer-register',activation_site+14),
            ('tss-selector',activation_site+20),('tss-selector-register',activation_site+19),
            ('activation-owner-target',symbols['activation_start_call_site']+1),
            ('activation-status-width',activation_return),('activation-refusal-branch',activation_return+4)]
        data_targets=[('request-version','.rodata',symbols['descriptor_request']),
            ('first-trap-target','.rodata',symbols['trap_table']),
            ('irq32-target','.rodata',symbols['trap_table']+32*8),
            ('last-trap-target','.rodata',symbols['trap_table']+255*8),
            ('idtr-limit','.rodata',symbols['idt_ptr']),
            ('gdtr-base','.rodata',symbols['gdt_ptr']+2),
            ('bootstrap-code32-gdt','.data',symbols['gdt']+8),
            ('bootstrap-code64-gdt','.data',symbols['gdt']+24)]
        for index,(path,image) in enumerate(zip(paths,parsed,strict=True)):
            original=path.read_bytes()
            def corrupt(label,address,section_name='.text'):
                section=image['sections'][section_name]
                raw=bytearray(original);offset=section['offset']+address-section['address']
                assert section['offset']<=offset<section['offset']+section['size']
                raw[offset]^=1;target=out/(str(image['bits'])+'-'+label+'.elf')
                target.write_bytes(raw);return target
            for label,address in targets:
                target=corrupt(label,address);pair=list(paths);pair[index]=target
                reject(str(image['bits'])+'-'+label,lambda:runtime.descriptor_start_binding(*pair,symbols),controls)
            for name,row in texts[index].items():
                target=corrupt('native-'+name,row['text_base'])
                reject(str(image['bits'])+'-native-'+name,
                    lambda:owner.descriptor_start_graph_text_binding(layer,runtime.elf(target.read_bytes())),controls)
            for label,address in activation_targets:
                target=corrupt(label,address);pair=list(paths);pair[index]=target
                assert runtime.descriptor_start_binding(*pair,symbols)==binding
                reject(str(image['bits'])+'-'+label,lambda:runtime.descriptor_start_activation_binding(*pair,symbols),controls)
            for label,section,address in data_targets:
                target=corrupt(label,address,section);pair=list(paths);pair[index]=target
                assert runtime.descriptor_start_binding(*pair,symbols)==binding
                reject(str(image['bits'])+'-'+label,lambda:runtime.descriptor_start_activation_binding(*pair,symbols),controls)
        for label,change in (
            ('old-descriptor-count-site',lambda s:s.update(descriptor_count_site=s['descriptor_arguments_site'])),
            ('old-descriptors-count-site',lambda s:s.update(descriptors_count_site=s['descriptor_arguments_site'])),
            ('gap-before-arguments',lambda s:s.update(descriptor_arguments_site=s['descriptor_arguments_site']+1)),
            ('unbound-postcall-store',lambda s:s.update(descriptor_guard_return=s['descriptor_guard_return']+7)),
            ('activation-before-owner-success',lambda s:s.update(descriptor_activate_site=s['descriptors_call_return']))):
            altered=dict(symbols);change(altered)
            reject(label,lambda:runtime.descriptor_start_binding(*paths,altered),controls)
        def physical_reject(label,changed_symbols=None,changed_loads=None,changed_roots=None):
            reject(label,lambda:runtime.descriptor_start_physical_views(
                symbols if changed_symbols is None else changed_symbols,
                physical['allocated_load_segments'] if changed_loads is None else changed_loads,
                physical['resident_roots'] if changed_roots is None else changed_roots),controls)
        for name in ('gdt','boot_request','boot_stack','idt','tss','descriptor_request','trap_table',
            'descriptor_state','stop_report_state','elf_pages_state','user_context','runtime_state',
            'exec_fetch_context','system_context','pml4','paging_request','user_memory_work','boot_work'):
            changed=dict(symbols);changed[name]+=8
            physical_reject('root-layout-'+name,changed_symbols=changed)
        for name,size in (('boot',65536),('fault',16384),('syscall',262144),('irq',262144)):
            changed=dict(symbols);changed[name+'_stack']=symbols['gdt'];changed[name+'_top']=symbols['gdt']+size
            physical_reject('overlap-'+name+'-stack',changed_symbols=changed)
        changed=dict(symbols);changed['descriptor_state']=symbols['gdt']+80
        physical_reject('observation-aliases-startup',changed_symbols=changed)
        changed=dict(symbols);changed['descriptor_request']=symbols['gdt']
        physical_reject('request-aliases-startup',changed_symbols=changed)
        for label,old,new in (('writable-load-executable',6,7),('request-load-writable',5,7)):
            loads=[dict(row) for row in physical['allocated_load_segments']]
            for row in loads:
                if row['flags']==old:row['flags']=new
            physical_reject(label,changed_loads=loads)
        for name in ('gdt','idt','descriptor_request','descriptor_state'):
            roots=[dict(row) for row in physical['resident_roots']]
            for row in roots:
                if row['name']==name:row['end']+=1;row['bytes']+=1
            physical_reject('resident-extent-'+name,changed_roots=roots)
        roots=[dict(row) for row in physical['resident_roots']]
        roots.append(dict(name='descriptor_start_startup',start=symbols['gdt'],
            end=symbols['boot_stack'],bytes=184320,kind='mutable'))
        physical_reject('added-overlapping-resident-root',changed_roots=roots)
        assert len(controls)==104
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
            native_object_count=89,preserved_predecessor_objects=88,closed_graph_objects=2,
            closed_graph_abi_records=3,closed_graph_relocations=1,gate_capacity=24,
            predecessor_report=layer['preserved_import_start_runtime_report'],
            descriptor_start_binding=binding,normal_request_and_activation_binding=strict,
            physical_views=views,complete_caller_and_provider_text_binding=texts[0],boot_stack_proof=stack,
            controlled_activation_variants_keep_caller_transport_binding=True,
            narrow_transport_not_normal_runtime_qualification=True,
            original_images_and_sources_preserved=True,source_input=owner.identity(Path(__file__).resolve()))
    except BaseException as error:report.update(status='FAIL',error=repr(error));raise
    finally:owner.write_json(out/'report.json',report)
    print(json.dumps({k:report[k] for k in ('status','native_object_count','preserved_predecessor_objects','rejected_controls','qemu_boots')}))
if __name__=='__main__':main()
