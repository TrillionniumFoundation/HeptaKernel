#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Reject changed paging-start roots, provider text, CR3 boundaries and receipts."""
from __future__ import annotations
import argparse,copy,json,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('Paging-start runtime proof requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import build_disk_init_runtime as runtime
import disk_init_paging_start_runtime_build_support as owner

def paging_start_layer(current):
    if current['schema']==owner.SCHEMA:return current
    receipt=current['preserved_paging_start_runtime_report'];raw=Path(receipt['path']).read_bytes()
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
    report=dict(schema='heptakernel.disk-init-paging-start-runtime-binding-test.v1',status='FAIL',
        native_executions=0,qemu_boots=0,runtime_qualified=False,full_linux_acceptance='HOLD',
        runtime_report=owner.identity(args.runtime_report.resolve()),output=str(out))
    try:
        built=json.loads(args.runtime_report.read_bytes());runtime.verify_runtime(built)
        layer=paging_start_layer(built['native']);owner.verify_build(layer)
        assert layer['schema']==owner.SCHEMA and layer['linked_object_count']==87
        predecessor=owner.read_preserved_runtime(layer);assert predecessor['linked_object_count']==86
        assert layer['object_sha256'][:86]==predecessor['object_sha256']
        assert layer['object_paths'][:86]==predecessor['object_paths']
        assert layer['ordinary_graph_sizes']==predecessor['ordinary_graph_sizes']+[2]
        part=layer['paging_start'];gate=part['graph']['prelink']
        assert (gate['objects'],gate['records'],gate['relocations'],gate['object_capacity'],gate['code'])==(2,3,1,24,0)
        physical=built['physical_binding'];symbols=physical['symbols']
        paths=[Path(built['executable'][key]['path']) for key in ('linked','image')]
        binding=runtime.paging_start_binding(*paths,symbols)
        assert binding==built['native_paging_start_binding']
        assert binding['root_bytes']==[184240,32] and binding['provider_root_bytes']==[320,24576,32]
        assert (binding['request_offset'],binding['tables_offset'],binding['counter_offset'],binding['status_offset'])==(57264,126896,272,280)
        assert binding['provider_status_bits']==32 and binding['coordinator_status_bits']==64
        assert binding['phase2_publication_remains_before_memory_start'] and binding['cr3_reload_binding_required']
        assert not binding['assembly_count_or_status_publications']
        strict=runtime.paging_binding(*paths,symbols)
        assert strict==built['native_paging_binding'] and strict['coordinator_export']==owner.EXPORT
        handoff=runtime.memory_start_binding(*paths,symbols)
        assert handoff==built['native_memory_start_binding']
        assert handoff['next_native_export']==owner.EXPORT and handoff['paging_count_owned_by_hia']
        assert runtime.user_memory_claim_binding(*paths,symbols)==built['native_user_memory_claim_binding']
        views=runtime.paging_start_physical_views(symbols,physical['allocated_load_segments'],physical['resident_roots'])
        assert views==physical['native_paging_start_containment'] and views['views']==physical['native_paging_start_views']
        assert views['provider_regions']==dict(request=[57264,320],tables=[126896,24576],receipt=[0,32])
        assert views['startup_preserved_regions']==[[0,272],[288,126608],[151472,32768]]
        assert views['all_four_active_stacks_excluded'] and views['new_resident_roots']==0
        assert views['phase_offset_in_preserved_region']==48 and views['phase2_kept_before_memory_start']
        for new,old in zip(views['provider_views'],physical['native_paging_views'],strict=True):
            assert all(new[key]==old[key] for key in ('name','address','bytes'))
        assert runtime.physical_binding(paths[0])==physical
        assert runtime.pages_start_alias_binding(*paths,symbols)==built['native_pages_start_alias_binding']
        parsed=[runtime.elf(path.read_bytes()) for path in paths]
        texts=[owner.paging_start_graph_text_binding(layer,image) for image in parsed]
        assert texts[0]==texts[1] and len(texts[0])==2
        controls=[]
        for name,change in (
            ('missing-predecessor',lambda x:x.pop('preserved_anon_start_runtime_report')),
            ('predecessor-sha',lambda x:x['preserved_anon_start_runtime_report'].update(sha256='0'*64)),
            ('predecessor-bytes',lambda x:x['preserved_anon_start_runtime_report'].update(bytes=x['preserved_anon_start_runtime_report']['bytes']+1)),
            ('predecessor-path',lambda x:x['preserved_anon_start_runtime_report'].update(path=str(out/'wrong-report.json'))),
            ('embedded-predecessor',lambda x:x.update(preserved_anon_start_runtime_native={})),
            ('predecessor-storage',lambda x:x.update(paging_start_predecessor_storage='unchecked-json'))):
            changed=dict(layer);changed['preserved_anon_start_runtime_report']=dict(layer['preserved_anon_start_runtime_report'])
            change(changed);reject(name,lambda:owner.read_preserved_runtime(changed),controls)
        for name,change in (
            ('omitted-transitive-source',lambda x:x['source_inputs'].pop('tests/disk_init_memory_build_support.py')),
            ('extra-source',lambda x:x['source_inputs'].update(
                {'tests/test_disk_init_paging_start_runtime_binding.py':owner.identity(Path(__file__).resolve())}))):
            changed=copy.deepcopy(part);change(changed)
            reject(name,lambda:owner.component.verify(changed),controls)
        site=symbols['paging_arguments_site'];returned=symbols['paging_call_return']
        targets=[('startup-base',site+3),('startup-length',site+8),
            ('receipt-base',site+15),('receipt-length',site+20),
            ('coordinator-target',symbols['paging_call_site']+1),
            ('status-width',returned),('refusal-branch',returned+4)]
        cr3_targets=[('cr3-expected-root',symbols['paging_activate_arguments_site']+15),
            ('cr3-candidate-root',symbols['paging_activate_arguments_site']+22),
            ('cr3-status-width',symbols['paging_activate_call_return'])]
        for index,(path,image) in enumerate(zip(paths,parsed,strict=True)):
            original=path.read_bytes();section=image['sections']['.text']
            def corrupt(label,address):
                raw=bytearray(original);offset=section['offset']+address-section['address']
                assert section['offset']<=offset<section['offset']+section['size']
                raw[offset]^=1;target=out/(str(image['bits'])+'-'+label+'.elf')
                target.write_bytes(raw);return target
            for label,address in targets:
                target=corrupt(label,address);pair=list(paths);pair[index]=target
                reject(str(image['bits'])+'-'+label,lambda:runtime.paging_start_binding(*pair,symbols),controls)
            for name,row in texts[index].items():
                target=corrupt('native-'+name,row['text_base'])
                reject(str(image['bits'])+'-native-'+name,
                    lambda:owner.paging_start_graph_text_binding(layer,runtime.elf(target.read_bytes())),controls)
            for label,address in cr3_targets:
                target=corrupt(label,address);pair=list(paths);pair[index]=target
                assert runtime.paging_start_binding(*pair,symbols)==binding
                assert runtime.memory_start_binding(*pair,symbols)==handoff
                assert runtime.boot_policy_binding(*pair,symbols)==built['native_boot_policy_binding']
                reject(str(image['bits'])+'-'+label,lambda:runtime.paging_binding(*pair,symbols),controls)
        for label,change in (
            ('old-count-in-assembly',lambda s:s.update(paging_count_site=s['paging_arguments_site'])),
            ('gap-before-arguments',lambda s:s.update(paging_arguments_site=s['paging_arguments_site']+1)),
            ('unbound-postcall-store',lambda s:s.update(paging_cr3_reload_site=s['paging_cr3_reload_site']+7)),
            ('paging-before-memory-start',lambda s:s.update(memory_start_guard_return=s['paging_arguments_site']+1))):
            altered=dict(symbols);change(altered)
            reject(label,lambda:runtime.paging_start_binding(*paths,altered),controls)
        def physical_reject(label,changed_symbols=None,changed_loads=None,changed_roots=None):
            reject(label,lambda:runtime.paging_start_physical_views(
                symbols if changed_symbols is None else changed_symbols,
                physical['allocated_load_segments'] if changed_loads is None else changed_loads,
                physical['resident_roots'] if changed_roots is None else changed_roots),controls)
        for name in ('boot_request','boot_stack','exec_fetch_context','runtime_state',
            'system_context','anon_context','paging_request','user_memory_work','pml4',
            'pdpt','kernel_pd','copy_pt','user_pd','user_pt','idt','boot_work','paging_receipt'):
            changed=dict(symbols);changed[name]+=8
            physical_reject('root-layout-'+name,changed_symbols=changed)
        for name,size in (('boot',65536),('fault',16384),('syscall',262144),('irq',262144)):
            changed=dict(symbols);changed[name+'_stack']=symbols['boot_request'];changed[name+'_top']=symbols['boot_request']+size
            physical_reject('overlap-'+name+'-stack',changed_symbols=changed)
        changed=dict(symbols);changed['paging_receipt']=symbols['boot_request']+32
        physical_reject('receipt-aliases-startup',changed_symbols=changed)
        loads=[dict(row) for row in physical['allocated_load_segments']]
        for row in loads:
            if row['flags']==6:row['flags']=7
        physical_reject('writable-load-executable',changed_loads=loads)
        for name in ('boot_work','paging_receipt'):
            roots=[dict(row) for row in physical['resident_roots']]
            for row in roots:
                if row['name']==name:row['end']+=1;row['bytes']+=1
            physical_reject('resident-extent-'+name,changed_roots=roots)
        roots=[dict(row) for row in physical['resident_roots']]
        roots.append(dict(name='paging_start_startup',start=symbols['boot_request'],
            end=symbols['boot_stack'],bytes=184240,kind='mutable'))
        physical_reject('added-overlapping-resident-root',changed_roots=roots)
        assert len(controls)==62
        assert owner.identity(args.runtime_report.resolve())==report['runtime_report']
        for key,path in zip(('linked','image'),paths,strict=True):assert owner.identity(path)==built['executable'][key]
        for name,row in built['source_inputs'].items():
            assert owner.identity(ROOT/name)==row
            assert owner.sha((Path(built['output'])/'inputs'/name).read_bytes())==row['sha256']
        stack=runtime.boot_stack.prove(built['executable'],symbols,expected_stop_kind='hia-stop-start-v1')
        assert stack==built['boot_stack_proof']
        assert stack['configured_stack_bytes']==stack['evaluated_stack_bytes']==65536
        assert (stack['minimum_capacity_multiple'],stack['additional_reserve_bytes'])==(3,4096)
        assert stack['required_stack_bytes']<=65536 and stack['candidate_only'] is False
        report.update(status='PASS',rejected_controls=len(controls),controls=controls,
            native_object_count=87,current_runtime_native_object_count=built['native']['linked_object_count'],
            preserved_predecessor_objects=86,closed_graph_objects=2,
            closed_graph_abi_records=3,closed_graph_relocations=1,gate_capacity=24,
            predecessor_report=layer['preserved_anon_start_runtime_report'],
            paging_start_binding=binding,paging_and_cr3_binding=strict,memory_start_handoff=handoff,
            physical_views=views,complete_caller_and_provider_text_binding=texts[0],boot_stack_proof=stack,
            controlled_cr3_variants_keep_caller_and_memory_handoff_binding=True,
            narrow_transport_not_normal_runtime_qualification=True,
            original_images_and_sources_preserved=True,source_input=owner.identity(Path(__file__).resolve()))
    except BaseException as error:report.update(status='FAIL',error=repr(error));raise
    finally:owner.write_json(out/'report.json',report)
    print(json.dumps({k:report[k] for k in ('status','native_object_count','preserved_predecessor_objects','rejected_controls','qemu_boots')}))
if __name__=='__main__':main()
