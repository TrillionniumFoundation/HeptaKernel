#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Reject changed stack-start arguments, status guards, native text and receipts."""
from __future__ import annotations
import argparse,json,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('Stack-start runtime proof requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import build_disk_init_runtime as runtime
import disk_init_stack_start_runtime_build_support as owner

def stack_start_layer(current):
    if current['schema']==owner.SCHEMA:return current
    receipt=current['preserved_stack_start_runtime_report'];raw=Path(receipt['path']).read_bytes()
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
    report=dict(schema='heptakernel.disk-init-stack-start-runtime-binding-test.v1',status='FAIL',
        native_executions=0,qemu_boots=0,runtime_qualified=False,full_linux_acceptance='HOLD',
        runtime_report=owner.identity(args.runtime_report.resolve()),output=str(out))
    try:
        built=json.loads(args.runtime_report.read_bytes());runtime.verify_runtime(built)
        layer=stack_start_layer(built['native']);owner.verify_build(layer)
        assert layer['schema']==owner.SCHEMA and layer['linked_object_count']==83
        predecessor=owner.read_preserved_runtime(layer);assert predecessor['linked_object_count']==82
        assert layer['object_sha256'][:82]==predecessor['object_sha256']
        assert layer['object_paths'][:82]==predecessor['object_paths']
        gate=layer['stack_start']['graph']['prelink']
        assert (gate['objects'],gate['records'],gate['relocations'],gate['object_capacity'],gate['code'])==(2,3,1,24,0)
        symbols=built['physical_binding']['symbols']
        paths=[Path(built['executable'][key]['path']) for key in ('linked','image')]
        binding=runtime.stack_binding(*paths,symbols);assert binding==built['native_stack_binding']
        parsed=[runtime.elf(path.read_bytes()) for path in paths]
        graphs=[owner.stack_start_graph_text_binding(layer,image) for image in parsed]
        assert graphs[0]==graphs[1] and len(graphs[0])==2
        assert binding['root_bytes']==[512,88,4096] and binding['provider_root_bytes']==[40,4096,16]
        assert binding['coordinator_status_bits']==64 and binding['provider_status_bits']==32
        assert binding['phase_and_counter_owned_by_hia'] and binding['initial_rsp_published_by_hia']
        assert not binding['assembly_phase_or_count_or_rsp_publications']
        controls=[]
        for name,change in (
            ('missing-predecessor',lambda x:x.pop('preserved_exec_start_runtime_report')),
            ('predecessor-sha',lambda x:x['preserved_exec_start_runtime_report'].update(sha256='0'*64)),
            ('predecessor-bytes',lambda x:x['preserved_exec_start_runtime_report'].update(bytes=x['preserved_exec_start_runtime_report']['bytes']+1)),
            ('predecessor-path',lambda x:x['preserved_exec_start_runtime_report'].update(path=str(out/'wrong-report.json'))),
            ('embedded-predecessor',lambda x:x.update(preserved_exec_start_runtime_native={})),
            ('predecessor-storage',lambda x:x.update(stack_start_predecessor_storage='unchecked-json'))):
            changed=dict(layer);changed['preserved_exec_start_runtime_report']=dict(layer['preserved_exec_start_runtime_report'])
            change(changed);reject(name,lambda:owner.read_preserved_runtime(changed),controls)
        site=symbols['stack_arguments_site'];returned=symbols['stack_call_return']
        targets=[('runtime-base',site+3),('runtime-length',site+8),
            ('startup-base',site+15),('startup-length',site+20),
            ('held-page-source',site+27),('page-length',site+33),
            ('coordinator-target',symbols['stack_call_site']+1),
            ('status-width',returned),('refusal-branch',returned+5)]
        for index,(path,image) in enumerate(zip(paths,parsed,strict=True)):
            original=path.read_bytes();text=image['sections']['.text']
            def corrupt(label,address):
                raw=bytearray(original);offset=text['offset']+address-text['address']
                assert text['offset']<=offset<text['offset']+text['size']
                raw[offset]^=1;target=out/(str(image['bits'])+'-'+label+'.elf')
                target.write_bytes(raw);return target
            for label,address in targets:
                target=corrupt(label,address);pair=list(paths);pair[index]=target
                reject(str(image['bits'])+'-'+label,lambda:runtime.stack_binding(*pair,symbols),controls)
            for name,row in graphs[index].items():
                target=corrupt('native-'+name,row['text_base'])
                reject(str(image['bits'])+'-native-'+name,
                    lambda:owner.stack_start_graph_text_binding(layer,runtime.elf(target.read_bytes())),controls)
        for label,change in (
            ('old-phase-in-assembly',lambda s:s.update(stack_phase_site=s['stack_arguments_site'])),
            ('old-count-in-assembly',lambda s:s.update(stack_count_site=s['stack_arguments_site'])),
            ('unbound-postcall-publication',lambda s:s.update(user_context_arguments_site=s['user_context_arguments_site']+8)),
            ('runtime-short-view',lambda s:s.update(exec_fetch_context_end=s['exec_fetch_context_end']-8)),
            ('request-overlap',lambda s:s.update(stack_request=s['stack_request']+8)),
            ('receipt-overlap',lambda s:s.update(stack_receipt=s['stack_receipt']-8)),
            ('startup-short-view',lambda s:s.update(startup_end=s['startup_end']-8))):
            altered=dict(symbols);change(altered)
            reject(label,lambda:runtime.stack_binding(*paths,altered),controls)
        for name,size in (('boot',65536),('fault',16384),('syscall',262144),('irq',262144)):
            altered=dict(symbols);altered[name+'_stack']=symbols['startup'];altered[name+'_top']=symbols['startup']+size
            reject('overlap-'+name+'-stack',lambda:runtime.stack_binding(*paths,altered),controls)
        assert len(controls)==39
        assert owner.identity(args.runtime_report.resolve())==report['runtime_report']
        for key,path in zip(('linked','image'),paths,strict=True):assert owner.identity(path)==built['executable'][key]
        for name,row in built['source_inputs'].items():
            assert owner.identity(ROOT/name)==row
            assert owner.sha((Path(built['output'])/'inputs'/name).read_bytes())==row['sha256']
        # The whole-image policy is unchanged; recompute actual reachable depth.
        stack=runtime.boot_stack.prove(built['executable'],symbols,expected_stop_kind='hia-stop-start-v1')
        assert stack==built['boot_stack_proof']
        report.update(status='PASS',current_runtime_native_object_count=built['native_linked_object_count'],rejected_controls=len(controls),controls=controls,
            native_object_count=83,preserved_predecessor_objects=82,closed_graph_objects=2,
            closed_graph_abi_records=3,closed_graph_relocations=1,gate_capacity=24,
            predecessor_report=layer['preserved_exec_start_runtime_report'],
            stack_start_binding=binding,two_object_native_text_binding=graphs[0],boot_stack_proof=stack,
            original_images_and_sources_preserved=True,source_input=owner.identity(Path(__file__).resolve()))
    except BaseException as error:report.update(status='FAIL',error=repr(error));raise
    finally:owner.write_json(out/'report.json',report)
    print(json.dumps({k:report[k] for k in ('status','native_object_count','preserved_predecessor_objects','rejected_controls','qemu_boots')}))
if __name__=='__main__':main()
