#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Reject changed anon-start roots, cross-contract bytes and predecessor custody."""
from __future__ import annotations
import argparse,copy,json,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('Anon-start runtime proof requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import build_disk_init_runtime as runtime
import disk_init_anon_start_runtime_build_support as owner

def anon_start_layer(current):
    if current['schema']==owner.SCHEMA:return current
    receipt=current['preserved_anon_start_runtime_report'];raw=Path(receipt['path']).read_bytes()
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
    report=dict(schema='heptakernel.disk-init-anon-start-runtime-binding-test.v1',status='FAIL',
        native_executions=0,original_privileged_provider_executions=0,qemu_boots=0,
        runtime_qualified=False,full_linux_acceptance='HOLD',
        runtime_report=owner.identity(args.runtime_report.resolve()),output=str(out))
    try:
        built=json.loads(args.runtime_report.read_bytes());runtime.verify_runtime(built)
        layer=anon_start_layer(built['native']);owner.verify_build(layer)
        assert layer['schema']==owner.SCHEMA and layer['linked_object_count']==86
        predecessor=owner.read_preserved_runtime(layer);assert predecessor['linked_object_count']==85
        assert layer['object_sha256'][:85]==predecessor['object_sha256']
        assert layer['object_paths'][:85]==predecessor['object_paths']
        retained=layer['preserved_vm_runtime_native'];assert retained['linked_object_count']==64
        assert layer['object_paths'][:64]==retained['object_paths']
        assert layer['object_sha256'][:64]==retained['object_sha256']
        assert layer['ordinary_graph_sizes']==predecessor['ordinary_graph_sizes']
        part=layer['anon_start'];caller=part['caller'];provider=layer['vm_frame']['native']
        crossing=owner.component.bind_provider(caller,provider)
        assert crossing==layer['anon_start_privileged_import_binding']
        assert (crossing['caller_contract'],crossing['provider_contract'])==(5,3)
        assert (crossing['provider_imports'],crossing['provider_abi_records'],crossing['provider_relocations'])==(7,10,11)
        assert not crossing['new_closed_ordinary_graph'] and not crossing['mixed_profile_native_prelink_gate_claimed']
        physical=built['physical_binding'];symbols=physical['symbols']
        paths=[Path(built['executable'][key]['path']) for key in ('linked','image')]
        binding=runtime.anon_start_binding(*paths,symbols)
        assert binding==built['native_anon_start_binding']
        assert binding['root_bytes']==[65600,16] and binding['provider_root_bytes']==[12288,12288,40960]
        assert binding['provider_status_bits']==binding['coordinator_status_bits']==64
        assert (binding['pool_offset'],binding['claim_offset'],binding['context_offset'])==(40960,53312,0)
        assert binding['counter_offset']==0 and binding['status_offset']==8
        assert not binding['assembly_count_or_status_publications'] and binding['privilege_effect_propagated']
        views=runtime.anon_start_physical_views(symbols,physical['allocated_load_segments'],physical['resident_roots'])
        assert views==physical['native_anon_start_containment'] and views['views']==physical['native_anon_start_views']
        assert views['provider_regions']==dict(context=[0,40960],pool=[40960,12288],claim=[53312,12288])
        assert views['preserved_paging_header']==[53248,64] and views['new_resident_roots']==0
        assert views['all_four_active_stacks_excluded'] and views['two_public_roots_pairwise_disjoint']
        assert views['observation_parent']['name']=='anon_init_state'
        for new,old in zip(views['provider_views'],physical['native_anon_init_views'],strict=True):
            assert all(new[key]==old[key] for key in ('name','address','bytes'))
        assert runtime.physical_binding(paths[0])==physical
        assert symbols['loader_alias_retire_guard_return']==symbols['anon_init_arguments_site']
        assert runtime.anonymous_binding(*paths,symbols)==built['native_anonymous_binding']
        parsed=[runtime.elf(path.read_bytes()) for path in paths]
        texts=[owner.anon_start_text_binding(layer,image) for image in parsed]
        assert texts[0]==texts[1] and len(texts[0])==2
        assert len(texts[0][owner.component.PROVIDER]['exports'])==3
        controls=[]
        for name,change in (
            ('missing-predecessor',lambda x:x.pop('preserved_pages_start_runtime_report')),
            ('predecessor-sha',lambda x:x['preserved_pages_start_runtime_report'].update(sha256='0'*64)),
            ('predecessor-bytes',lambda x:x['preserved_pages_start_runtime_report'].update(bytes=x['preserved_pages_start_runtime_report']['bytes']+1)),
            ('predecessor-path',lambda x:x['preserved_pages_start_runtime_report'].update(path=str(out/'wrong-report.json'))),
            ('embedded-predecessor',lambda x:x.update(preserved_pages_start_runtime_native={})),
            ('predecessor-storage',lambda x:x.update(anon_start_predecessor_storage='unchecked-json'))):
            changed=dict(layer);changed['preserved_pages_start_runtime_report']=dict(layer['preserved_pages_start_runtime_report'])
            change(changed);reject(name,lambda:owner.read_preserved_runtime(changed),controls)
        for name,record,field,value in (
            ('caller-result-width',0,'result',3),('caller-effect-erased',0,'effects',14),
            ('caller-parameter-order',0,'parameters',[7,6,6]),
            ('caller-contract-erased',0,'contract',1),
            ('provider-result-width',1,'result',3),('provider-effect-erased',1,'effects',14)):
            changed_caller=copy.deepcopy(caller);changed_provider=copy.deepcopy(provider)
            target=changed_caller if record==0 else changed_provider
            rows=[r for r in target['contract']['records'] if r['name']==owner.component.PROVIDER]
            assert len(rows)==1;rows[0][field]=value
            reject(name,lambda:owner.component.bind_provider(changed_caller,changed_provider),controls)
        for name,change in (
            ('omitted-transitive-source',lambda x:x['source_inputs'].pop('tools/hia_anoncall_overlay.py')),
            ('extra-source',lambda x:x['source_inputs'].update(
                {'tests/test_disk_init_anon_start_runtime_binding.py':owner.identity(Path(__file__).resolve())}))):
            changed=copy.deepcopy(part);change(changed)
            reject(name,lambda:owner.component.verify(changed),controls)
        site=symbols['anon_init_arguments_site'];returned=symbols['anon_init_call_return']
        targets=[('system-base',site+3),('system-length',site+8),
            ('observation-base',site+15),('observation-length',site+20),
            ('coordinator-target',symbols['anon_init_call_site']+1),
            ('status-width',returned),('refusal-branch',returned+4)]
        for index,(path,image) in enumerate(zip(paths,parsed,strict=True)):
            original=path.read_bytes()
            def corrupt(label,section_name,address):
                section=image['sections'][section_name]
                raw=bytearray(original);offset=section['offset']+address-section['address']
                assert section['offset']<=offset<section['offset']+section['size']
                raw[offset]^=1;target=out/(str(image['bits'])+'-'+label+'.elf')
                target.write_bytes(raw);return target
            for label,address in targets:
                target=corrupt(label,'.text',address);pair=list(paths);pair[index]=target
                reject(str(image['bits'])+'-'+label,lambda:runtime.anon_start_binding(*pair,symbols),controls)
            native_targets=[('caller-text',texts[index][owner.EXPORT]['text_base'])]
            native_targets.extend(('provider-'+name,address) for name,address in texts[index][owner.component.PROVIDER]['exports'].items())
            for label,address in native_targets:
                target=corrupt(label,'.text',address)
                reject(str(image['bits'])+'-'+label,
                    lambda:owner.anon_start_text_binding(layer,runtime.elf(target.read_bytes())),controls)
            for label,section_name,offset in (
                ('caller-metadata-magic','.hia.aabi',0),('caller-metadata-contract','.hia.aabi',344),
                ('provider-metadata-magic','.hia.vabi',0),('provider-metadata-contract','.hia.vabi',344)):
                target=corrupt(label,section_name,image['sections'][section_name]['address']+offset)
                reject(str(image['bits'])+'-'+label,
                    lambda:owner.anon_start_text_binding(layer,runtime.elf(target.read_bytes())),controls)
            row=texts[index][owner.EXPORT]
            target=corrupt('privileged-import-target','.text',row['text_base']+row['relocations'][0]['offset'])
            reject(str(image['bits'])+'-privileged-import-target',
                lambda:owner.anon_start_text_binding(layer,runtime.elf(target.read_bytes())),controls)
        for label,change in (
            ('old-count-in-assembly',lambda s:s.update(anon_init_count_site=s['anon_init_arguments_site'])),
            ('gap-before-arguments',lambda s:s.update(anon_init_arguments_site=s['anon_init_arguments_site']+1)),
            ('unbound-postcall-store',lambda s:s.update(stack_arguments_site=s['stack_arguments_site']+7)),
            ('retirement-after-initializer',lambda s:s.update(loader_alias_retire_guard_return=s['anon_init_arguments_site']+1))):
            altered=dict(symbols);change(altered)
            reject(label,lambda:runtime.anon_start_binding(*paths,altered),controls)
        def physical_reject(label,changed_symbols=None,changed_loads=None,changed_roots=None):
            reject(label,lambda:runtime.anon_start_physical_views(
                symbols if changed_symbols is None else changed_symbols,
                physical['allocated_load_segments'] if changed_loads is None else changed_loads,
                physical['resident_roots'] if changed_roots is None else changed_roots),controls)
        for name in ('system_context','system_context_end','anon_context','anon_context_end',
            'pmm_work','paging_request','user_memory_work','user_memory_work_end',
            'frame_bridge_context','anon_init_state','loader_alias_retire_receipt','elf_envelope'):
            changed=dict(symbols);changed[name]+=8
            physical_reject('root-layout-'+name,changed_symbols=changed)
        for name,size in (('boot',65536),('fault',16384),('syscall',262144),('irq',262144)):
            changed=dict(symbols);changed[name+'_stack']=symbols['system_context'];changed[name+'_top']=symbols['system_context']+size
            physical_reject('overlap-'+name+'-stack',changed_symbols=changed)
        changed=dict(symbols)
        changed['anon_init_state']=symbols['system_context']+65600-16
        changed['loader_alias_retire_receipt']=changed['anon_init_state']-64
        changed['elf_envelope']=changed['anon_init_state']+16
        physical_reject('observation-aliases-system',changed_symbols=changed)
        loads=[dict(row) for row in physical['allocated_load_segments']]
        for row in loads:
            if row['flags']==6:row['flags']=7
        physical_reject('writable-load-executable',changed_loads=loads)
        for name in ('system_context','anon_init_state'):
            roots=[dict(row) for row in physical['resident_roots']]
            for row in roots:
                if row['name']==name:row['end']+=1;row['bytes']+=1
            physical_reject('resident-extent-'+name,changed_roots=roots)
        roots=[dict(row) for row in physical['resident_roots']]
        roots.append(dict(name='anon_start_system',start=symbols['system_context'],
            end=symbols['system_context']+65600,bytes=65600,kind='mutable'))
        physical_reject('added-overlapping-resident-root',changed_roots=roots)
        assert len(controls)==71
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
            native_object_count=86,preserved_predecessor_objects=85,preserved_vm_dependency_objects=64,
            ordinary_gate_groups=layer['ordinary_graph_sizes'],ordinary_gate_groups_unchanged=True,
            new_closed_ordinary_graph=False,mixed_native_prelink_gate_claimed=False,
            predecessor_report=layer['preserved_pages_start_runtime_report'],
            anon_start_binding=binding,physical_views=views,cross_contract_binding=crossing,
            complete_caller_and_provider_text_binding=texts[0],boot_stack_proof=stack,
            original_images_and_sources_preserved=True,
            source_input=owner.identity(Path(__file__).resolve()))
    except BaseException as error:report.update(status='FAIL',error=repr(error));raise
    finally:owner.write_json(out/'report.json',report)
    print(json.dumps({k:report[k] for k in ('status','native_object_count','preserved_predecessor_objects','rejected_controls','qemu_boots')}))
if __name__=='__main__':main()
