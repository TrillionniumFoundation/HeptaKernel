#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Reject changed pages-start roots, alias lifetime, guards, text and receipts."""
from __future__ import annotations
import argparse,json,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('Pages-start runtime proof requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import build_disk_init_runtime as runtime
import disk_init_pages_start_runtime_build_support as owner

def pages_start_layer(current):
    if current['schema']==owner.SCHEMA:return current
    receipt=current['preserved_pages_start_runtime_report'];raw=Path(receipt['path']).read_bytes()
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
    report=dict(schema='heptakernel.disk-init-pages-start-runtime-binding-test.v1',status='FAIL',
        native_executions=0,qemu_boots=0,runtime_qualified=False,full_linux_acceptance='HOLD',
        runtime_report=owner.identity(args.runtime_report.resolve()),output=str(out))
    try:
        built=json.loads(args.runtime_report.read_bytes());runtime.verify_runtime(built)
        layer=pages_start_layer(built['native']);owner.verify_build(layer)
        assert layer['schema']==owner.SCHEMA and layer['linked_object_count']==85
        predecessor=owner.read_preserved_runtime(layer);assert predecessor['linked_object_count']==84
        assert layer['object_sha256'][:84]==predecessor['object_sha256']
        assert layer['object_paths'][:84]==predecessor['object_paths']
        gate=layer['pages_start']['graph']['prelink']
        assert (gate['objects'],gate['records'],gate['relocations'],gate['object_capacity'],gate['code'])==(3,6,6,24,0)
        physical=built['physical_binding'];symbols=physical['symbols']
        paths=[Path(built['executable'][key]['path']) for key in ('linked','image')]
        binding=runtime.pages_start_binding(*paths,symbols)
        assert binding==built['native_pages_start_binding']
        assert binding['root_bytes']==[512,66792,20480]
        assert binding['provider_root_bytes']==['40 + file_size',20480,488]
        assert binding['coordinator_status_bits']==64 and binding['provider_status_bits']==32
        assert (binding['envelope_offset'],binding['work_offset'],binding['counter_offset'],binding['status_offset'])==(1216,160,752,760)
        assert binding['summary_copies']==[[624,80],[632,88],[616,208]]
        assert binding['summary_publication_includes_refusal'] and not binding['assembly_phase_count_status_or_summary_publications']
        assert binding['loader_alias_lifetime_binding_required']
        alias_binding=runtime.pages_start_alias_binding(*paths,symbols)
        assert alias_binding==built['native_pages_start_alias_binding']
        assert alias_binding['loader_alias_reload_completed_before_use'] and alias_binding['loader_alias_retired_only_after_successful_pages']
        handoff=runtime.exec_start_binding(*paths,symbols)
        assert handoff['next_native_export']==owner.EXPORT and handoff['phase8_after_success_owned_by_hia']
        views=runtime.pages_start_physical_views(symbols,physical['allocated_load_segments'],physical['resident_roots'])
        assert views==physical['native_pages_start_containment']
        assert views['views']==physical['native_pages_start_views']
        alias=views['loader_alias']
        for key in ('virtual','bytes','writable','executable','user_accessible'):
            assert alias[key]==physical['supervisor_loader_alias'][key]
        assert alias['claim_receipt_address']==physical['native_paging_claim_receipt']['address']
        assert alias['physical_frame_offsets']==[136,144,152,160,168]
        assert alias['page_order']==physical['user_memory_physical_sources']['page_order'][1:]
        assert alias['physical_contiguity_required'] is False
        assert runtime.physical_binding(paths[0])==physical
        parsed=[runtime.elf(path.read_bytes()) for path in paths]
        graphs=[owner.pages_start_graph_text_binding(layer,image) for image in parsed]
        assert graphs[0]==graphs[1] and len(graphs[0])==3
        assert set(graphs[0][owner.component.PROVIDER]['exports'])=={owner.component.PLAN,owner.component.PROVIDER}
        controls=[]
        for name,change in (
            ('missing-predecessor',lambda x:x.pop('preserved_context_start_runtime_report')),
            ('predecessor-sha',lambda x:x['preserved_context_start_runtime_report'].update(sha256='0'*64)),
            ('predecessor-bytes',lambda x:x['preserved_context_start_runtime_report'].update(bytes=x['preserved_context_start_runtime_report']['bytes']+1)),
            ('predecessor-path',lambda x:x['preserved_context_start_runtime_report'].update(path=str(out/'wrong-report.json'))),
            ('embedded-predecessor',lambda x:x.update(preserved_context_start_runtime_native={})),
            ('predecessor-storage',lambda x:x.update(pages_start_predecessor_storage='unchecked-json'))):
            changed=dict(layer);changed['preserved_context_start_runtime_report']=dict(layer['preserved_context_start_runtime_report'])
            change(changed);reject(name,lambda:owner.read_preserved_runtime(changed),controls)
        site=symbols['elf_pages_arguments_site'];returned=symbols['pages_call_return']
        targets=[('runtime-base',site+3),('runtime-length',site+8),
            ('late-base',site+15),('late-length',site+20),
            ('pages-alias',site+26),('pages-length',site+32),
            ('coordinator-target',symbols['pages_call_site']+1),
            ('status-width',returned),('refusal-branch',returned+5),
            ('paging-startup-root',symbols['paging_arguments_site']+3),
            # The live CR3 root is now the coordinator's third ABI word:
            # observation pointer/length occupy the first twelve argument bytes.
            ('alias-reload-root',symbols['paging_activate_arguments_site']+15),
            ('alias-reload-guard',symbols['paging_activate_call_return']+7),
            ('retirement-request-root',symbols['loader_alias_retire_arguments_site']+3)]
        for index,(path,image) in enumerate(zip(paths,parsed,strict=True)):
            original=path.read_bytes();section=image['sections']['.text']
            def corrupt(label,address):
                raw=bytearray(original);offset=section['offset']+address-section['address']
                assert section['offset']<=offset<section['offset']+section['size']
                raw[offset]^=1;target=out/(str(image['bits'])+'-'+label+'.elf')
                target.write_bytes(raw);return target
            for label,address in targets:
                target=corrupt(label,address);pair=list(paths);pair[index]=target
                alias_control=label in ('paging-startup-root','alias-reload-root','alias-reload-guard','retirement-request-root')
                if alias_control:
                    assert runtime.pages_start_binding(*pair,symbols)==binding
                    assert runtime.boot_policy_binding(*pair,symbols)==built['native_boot_policy_binding']
                checker=runtime.pages_start_alias_binding if alias_control else runtime.pages_start_binding
                reject(str(image['bits'])+'-'+label,lambda:checker(*pair,symbols),controls)
            for name,row in graphs[index].items():
                target=corrupt('native-'+name,row['text_base'])
                reject(str(image['bits'])+'-native-'+name,
                    lambda:owner.pages_start_graph_text_binding(layer,runtime.elf(target.read_bytes())),controls)
        for label,change in (
            ('old-phase-in-assembly',lambda s:s.update(elf_pages_phase_site=s['elf_pages_arguments_site'])),
            ('old-count-in-assembly',lambda s:s.update(elf_pages_count_site=s['elf_pages_arguments_site'])),
            ('unbound-postcall-publication',lambda s:s.update(loader_alias_retire_count_site=s['loader_alias_retire_count_site']+8)),
            ('gap-before-arguments',lambda s:s.update(elf_pages_arguments_site=s['elf_pages_arguments_site']+1)),
            ('user-entry-before-alias-retirement',lambda s:s.update(enter_call_site=s['loader_alias_retire_guard_return']))):
            altered=dict(symbols);change(altered)
            reject(label,lambda:runtime.pages_start_binding(*paths,altered),controls)
        def physical_reject(label,changed_symbols=None,changed_loads=None,changed_roots=None):
            reject(label,lambda:runtime.pages_start_physical_views(
                symbols if changed_symbols is None else changed_symbols,
                physical['allocated_load_segments'] if changed_loads is None else changed_loads,
                physical['resident_roots'] if changed_roots is None else changed_roots),controls)
        for name in ('startup','elf_page_work','elf_pages_summary','elf_page_work_end',
                'elf_pages_state','elf_envelope','elf_file','exec_start_late_end',
                'exec_fetch_context','runtime_state','user_memory_work','copy_pt'):
            changed=dict(symbols);changed[name]+=8
            physical_reject('root-layout-'+name,changed_symbols=changed)
        for name,size in (('boot',65536),('fault',16384),('syscall',262144),('irq',262144)):
            changed=dict(symbols);changed[name+'_stack']=symbols['startup'];changed[name+'_top']=symbols['startup']+size
            physical_reject('overlap-'+name+'-stack',changed_symbols=changed)
        changed=[dict(row) for row in physical['allocated_load_segments']]
        for row in changed:
            if row['flags']==6:row['flags']=7
        physical_reject('writable-load-permissions',changed_loads=changed)
        changed=[dict(row) for row in physical['resident_roots']]
        for row in changed:
            if row['name']=='elf_envelope':row['end']=symbols['exec_start_late_end']+1
        physical_reject('contained-root-end',changed_roots=changed)
        changed=[dict(row) for row in physical['resident_roots']]
        changed.append(dict(name='pages_start_late',start=symbols['startup'],
            end=symbols['exec_start_late_end'],bytes=66792,kind='mutable'))
        physical_reject('overlapping-added-resident-root',changed_roots=changed)
        assert len(controls)==62
        assert owner.identity(args.runtime_report.resolve())==report['runtime_report']
        for key,path in zip(('linked','image'),paths,strict=True):assert owner.identity(path)==built['executable'][key]
        for name,row in built['source_inputs'].items():
            assert owner.identity(ROOT/name)==row
            assert owner.sha((Path(built['output'])/'inputs'/name).read_bytes())==row['sha256']
        stack=runtime.boot_stack.prove(built['executable'],symbols)
        assert stack==built['boot_stack_proof']
        report.update(status='PASS',rejected_controls=len(controls),controls=controls,
            native_object_count=85,preserved_predecessor_objects=84,closed_graph_objects=3,
            closed_graph_abi_records=6,closed_graph_relocations=6,gate_capacity=24,
            predecessor_report=layer['preserved_context_start_runtime_report'],
            pages_start_binding=binding,pages_start_alias_binding=alias_binding,physical_views=views,
            controlled_alias_variants_keep_caller_binding=True,narrow_byte_binding_not_normal_runtime_qualification=True,
            three_object_native_text_binding=graphs[0],boot_stack_proof=stack,
            original_images_and_sources_preserved=True,source_input=owner.identity(Path(__file__).resolve()))
    except BaseException as error:report.update(status='FAIL',error=repr(error));raise
    finally:owner.write_json(out/'report.json',report)
    print(json.dumps({k:report[k] for k in ('status','native_object_count','preserved_predecessor_objects','rejected_controls','qemu_boots')}))
if __name__=='__main__':main()
