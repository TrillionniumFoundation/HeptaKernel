#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Reject changed context-start roots, status guards, native text and receipts."""
from __future__ import annotations
import argparse,json,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('Context-start runtime proof requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import build_disk_init_runtime as runtime
import disk_init_context_start_runtime_build_support as owner

def context_start_layer(current):
    if current['schema']==owner.SCHEMA:return current
    receipt=current['preserved_context_start_runtime_report'];raw=Path(receipt['path']).read_bytes()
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
    report=dict(schema='heptakernel.disk-init-context-start-runtime-binding-test.v1',status='FAIL',
        native_executions=0,qemu_boots=0,runtime_qualified=False,full_linux_acceptance='HOLD',
        runtime_report=owner.identity(args.runtime_report.resolve()),output=str(out))
    try:
        built=json.loads(args.runtime_report.read_bytes());runtime.verify_runtime(built)
        layer=context_start_layer(built['native']);owner.verify_build(layer)
        assert layer['schema']==owner.SCHEMA and layer['linked_object_count']==84
        predecessor=owner.read_preserved_runtime(layer);assert predecessor['linked_object_count']==83
        assert layer['object_sha256'][:83]==predecessor['object_sha256']
        assert layer['object_paths'][:83]==predecessor['object_paths']
        gate=layer['context_start']['graph']['prelink']
        assert (gate['objects'],gate['records'],gate['relocations'],gate['object_capacity'],gate['code'])==(2,3,1,24,0)
        physical=built['physical_binding'];symbols=physical['symbols']
        paths=[Path(built['executable'][key]['path']) for key in ('linked','image')]
        binding=runtime.context_start_binding(*paths,symbols)
        assert binding==built['native_context_start_binding']
        assert binding['root_bytes']==[80,1280] and binding['provider_root_bytes']==[80,88,192]
        assert binding['coordinator_status_bits']==64 and binding['provider_status_bits']==32
        assert (binding['startup_offset'],binding['context_offset'],binding['counter_offset'],binding['status_offset'])==(464,0,1264,1272)
        assert not binding['assembly_count_or_status_publications']
        assert binding['privileged_activation_remains_after_success']
        views=runtime.context_start_physical_views(symbols,physical['allocated_load_segments'],physical['resident_roots'])
        assert views==physical['native_context_start_containment']
        assert views['views']==physical['native_context_start_views']
        assert runtime.physical_binding(paths[0])==physical
        parsed=[runtime.elf(path.read_bytes()) for path in paths]
        graphs=[owner.context_start_graph_text_binding(layer,image) for image in parsed]
        assert graphs[0]==graphs[1] and len(graphs[0])==2
        controls=[]
        for name,change in (
            ('missing-predecessor',lambda x:x.pop('preserved_stack_start_runtime_report')),
            ('predecessor-sha',lambda x:x['preserved_stack_start_runtime_report'].update(sha256='0'*64)),
            ('predecessor-bytes',lambda x:x['preserved_stack_start_runtime_report'].update(bytes=x['preserved_stack_start_runtime_report']['bytes']+1)),
            ('predecessor-path',lambda x:x['preserved_stack_start_runtime_report'].update(path=str(out/'wrong-report.json'))),
            ('embedded-predecessor',lambda x:x.update(preserved_stack_start_runtime_native={})),
            ('predecessor-storage',lambda x:x.update(context_start_predecessor_storage='unchecked-json'))):
            changed=dict(layer);changed['preserved_stack_start_runtime_report']=dict(layer['preserved_stack_start_runtime_report'])
            change(changed);reject(name,lambda:owner.read_preserved_runtime(changed),controls)
        site=symbols['user_context_arguments_site'];returned=symbols['user_context_call_return']
        targets=[('request-base',site+3),('request-length',site+8),
            ('late-base',site+15),('late-length',site+20),
            ('coordinator-target',symbols['user_context_call_site']+1),
            ('status-width',returned),('refusal-branch',returned+5)]
        for index,(path,image) in enumerate(zip(paths,parsed,strict=True)):
            original=path.read_bytes();section=image['sections']['.text']
            def corrupt(label,address):
                raw=bytearray(original);offset=section['offset']+address-section['address']
                assert section['offset']<=offset<section['offset']+section['size']
                raw[offset]^=1;target=out/(str(image['bits'])+'-'+label+'.elf')
                target.write_bytes(raw);return target
            for label,address in targets:
                target=corrupt(label,address);pair=list(paths);pair[index]=target
                reject(str(image['bits'])+'-'+label,lambda:runtime.context_start_binding(*pair,symbols),controls)
            for name,row in graphs[index].items():
                target=corrupt('native-'+name,row['text_base'])
                reject(str(image['bits'])+'-native-'+name,
                    lambda:owner.context_start_graph_text_binding(layer,runtime.elf(target.read_bytes())),controls)
        for label,change in (
            ('old-count-in-assembly',lambda s:s.update(user_context_count_site=s['user_context_arguments_site'])),
            ('unbound-postcall-publication',lambda s:s.update(gs_arguments_site=s['gs_arguments_site']+8)),
            ('gap-before-arguments',lambda s:s.update(user_context_arguments_site=s['user_context_arguments_site']+1))):
            altered=dict(symbols);change(altered)
            reject(label,lambda:runtime.context_start_binding(*paths,altered),controls)
        def physical_reject(label,changed_symbols=None,changed_loads=None,changed_roots=None):
            reject(label,lambda:runtime.context_start_physical_views(
                symbols if changed_symbols is None else changed_symbols,
                physical['allocated_load_segments'] if changed_loads is None else changed_loads,
                physical['resident_roots'] if changed_roots is None else changed_roots),controls)
        for name in ('user_context_state','irq_state','initial_frame','startup',
                'stack_receipt','captured_frame','startup_end','elf_page_work'):
            changed=dict(symbols);changed[name]+=8
            physical_reject('late-layout-'+name,changed_symbols=changed)
        changed=dict(symbols);changed['user_context_request']=symbols['user_context']+1240
        physical_reject('request-overlaps-whole-late-view',changed_symbols=changed)
        for name,size in (('boot',65536),('fault',16384),('syscall',262144),('irq',262144)):
            changed=dict(symbols);changed[name+'_stack']=symbols['user_context'];changed[name+'_top']=symbols['user_context']+size
            physical_reject('overlap-'+name+'-stack',changed_symbols=changed)
        for expected,label in ((5,'readonly'),(6,'writable')):
            changed=[dict(row) for row in physical['allocated_load_segments']]
            for row in changed:
                if row['flags']==expected:row['flags']=7
            physical_reject(label+'-load-permissions',changed_loads=changed)
        changed=[dict(row) for row in physical['resident_roots']]
        for row in changed:
            if row['name']=='startup':row['end']=symbols['irq_state']+1
        physical_reject('contained-root-end',changed_roots=changed)
        changed=[dict(row) for row in physical['resident_roots']]
        changed.append(dict(name='context_start_late',start=symbols['user_context'],
            end=symbols['irq_state'],bytes=1280,kind='mutable'))
        physical_reject('overlapping-added-resident-root',changed_roots=changed)
        assert len(controls)==44
        assert owner.identity(args.runtime_report.resolve())==report['runtime_report']
        for key,path in zip(('linked','image'),paths,strict=True):assert owner.identity(path)==built['executable'][key]
        for name,row in built['source_inputs'].items():
            assert owner.identity(ROOT/name)==row
            assert owner.sha((Path(built['output'])/'inputs'/name).read_bytes())==row['sha256']
        stack=runtime.boot_stack.prove(built['executable'],symbols,expected_stop_kind='hia-stop-start-v1')
        assert stack==built['boot_stack_proof']
        report.update(status='PASS',current_runtime_native_object_count=built['native_linked_object_count'],rejected_controls=len(controls),controls=controls,
            native_object_count=84,preserved_predecessor_objects=83,closed_graph_objects=2,
            closed_graph_abi_records=3,closed_graph_relocations=1,gate_capacity=24,
            predecessor_report=layer['preserved_stack_start_runtime_report'],
            context_start_binding=binding,physical_views=views,
            two_object_native_text_binding=graphs[0],boot_stack_proof=stack,
            original_images_and_sources_preserved=True,source_input=owner.identity(Path(__file__).resolve()))
    except BaseException as error:report.update(status='FAIL',error=repr(error));raise
    finally:owner.write_json(out/'report.json',report)
    print(json.dumps({k:report[k] for k in ('status','native_object_count','preserved_predecessor_objects','rejected_controls','qemu_boots')}))
if __name__=='__main__':main()
