#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check the retained runtime98 dispatcher and its transport in current runtime100."""
from __future__ import annotations
import argparse
import copy
import json
from pathlib import Path
import sys
if sys.flags.optimize or not __debug__:
    raise SystemExit('Callback dispatch runtime binding requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import build_disk_init_runtime as runtime
import disk_init_boot_progress_runtime_build_support as progressing
import disk_init_callback_dispatch_runtime_build_support as owner
import disk_init_callback_dispatch_transport_binding as transport


def reject(name,action,controls):
    try:action()
    except (AssertionError,KeyError,ValueError) as error:
        controls.append(dict(name=name,status='REJECT',exception=type(error).__name__))
    else:raise AssertionError(('changed dispatcher binding accepted',name))


def run(runtime_report,output):
    runtime_report=Path(runtime_report).resolve();output=Path(output).resolve()
    output.mkdir(parents=True,exist_ok=False)
    report=dict(schema='heptakernel.disk-init-callback-dispatch-runtime-binding.v1',status='FAIL',
        runtime_report=owner.identity(runtime_report),native_executions=0,guest_executions=0,
        changed_image_executions=0,runtime_qualified=False,full_linux_acceptance='HOLD')
    try:
        built=runtime.verify_runtime(runtime_report)
        assert built['native']['linked_object_count']==100
        progress=runtime.native.read_preserved_runtime(built['native'])
        assert progress['schema']==progressing.SCHEMA and progress['linked_object_count']==99
        layer=progressing.read_preserved_runtime(progress);owner.verify_build(layer)
        previous=owner.read_preserved_runtime(layer)
        assert layer['linked_object_count']==98 and previous['linked_object_count']==97
        assert layer['object_paths'][:97]==previous['object_paths']
        assert layer['object_sha256'][:97]==previous['object_sha256']
        assert layer['ordinary_graph_sizes']==previous['ordinary_graph_sizes']+[2]
        part=layer['callback_dispatch'];gate=part['graph']['prelink']
        assert (gate['objects'],gate['records'],gate['relocations'],gate['object_capacity'],gate['code'])==(2,3,1,24,0)
        assert part['providers'][owner.PROVIDER]==previous['callback_finish']['caller']
        assert part['original_provider_report']==previous['callback_finish_report']
        physical=built['physical_binding'];symbols=physical['symbols']
        paths=[Path(built['executable'][name]['path']) for name in ('linked','image')]
        parsed=[runtime.elf(path.read_bytes()) for path in paths]
        binding=runtime.callback_finish_binding(*paths,symbols)
        assert binding==built['native_callback_finish_binding']
        assert binding['machine_argument_words']==6 and binding['bridge_status_bits']==binding['terminal_action_bits']==64
        assert binding['full_width_terminal_action_comparison'] and binding['complete_bridge_result_in_sixth_argument']
        views=runtime.callback_finish_physical_views(symbols,physical['allocated_load_segments'],physical['resident_roots'])
        assert views==physical['native_callback_finish_containment'] and views['new_resident_roots']==0
        assert views['frame_scalar']==symbols['syscall_top']-160 and views['frame_and_runtime_pairwise_disjoint']
        for name in ('syscall_exit','callback_finish'):
            proof=built[name+'_stack_proof']
            assert proof['required_stack_bytes']<=proof['configured_stack_bytes']==262144
            assert proof['minimum_capacity_multiple']==3 and proof['additional_reserve_bytes']==4096
        assert built['callback_finish_stack_proof']['callback_dispatch_transport_bound']
        controls=[];receipt='preserved_import_prepare_runtime_report'
        for label,field,value in (('predecessor-digest','sha256','0'*64),
                                 ('predecessor-size','bytes',layer[receipt]['bytes']+1),
                                 ('predecessor-path','path',str(output/'missing.json'))):
            changed=copy.deepcopy(layer);changed[receipt][field]=value
            reject(label,lambda:owner.read_preserved_runtime(changed),controls)
        for index,(path,image) in enumerate(zip(paths,parsed,strict=True)):
            original=path.read_bytes();section=image['sections']['.text']
            for name,row in binding['parts'].items():
                changed=bytearray(original);at=section['offset']+row['address']-section['address']
                assert section['offset']<=at<section['offset']+section['size']
                changed[at]^=1;target=output/f'{image["bits"]}-transport-{name}.elf';target.write_bytes(changed)
                pair=list(paths);pair[index]=target
                reject(f'{image["bits"]}-transport-{name}',lambda:transport.bind(*pair,symbols),controls)
            graph=owner.callback_dispatch_graph_text_binding(layer,image)
            for name,row in graph.items():
                for kind in ('text','metadata'):
                    changed=bytearray(original)
                    if kind=='text':at=section['offset']+row['text_base']-section['address']
                    else:at=image['sections']['.hia.abi']['offset']+row['metadata_offset']+row['metadata_bytes']-1
                    changed[at]^=1;target=output/f'{image["bits"]}-{name}-{kind}.elf';target.write_bytes(changed)
                    reject(f'{image["bits"]}-{name}-{kind}',
                           lambda:owner.callback_dispatch_graph_text_binding(layer,runtime.elf(target.read_bytes())),controls)
        for name in sorted(transport.LABELS):
            changed=dict(symbols);changed[name]+=1
            reject('symbol-'+name,lambda:transport.bind(*paths,changed),controls)
        physical_names=('runtime_state','exec_fetch_context','exec_fetch_context_end','captured_frame',
                        'user_context_end','syscall_stack','syscall_top')
        for name in physical_names:
            changed=dict(symbols);changed[name]+=8
            reject('physical-'+name,lambda:runtime.callback_finish_physical_views(
                changed,physical['allocated_load_segments'],physical['resident_roots']),controls)
        for stem,size in (('boot',65536),('fault',16384),('irq',262144)):
            changed=dict(symbols);changed[stem+'_stack']=symbols['syscall_top']-160;changed[stem+'_top']=changed[stem+'_stack']+size
            reject('frame-overlap-'+stem,lambda:runtime.callback_finish_physical_views(
                changed,physical['allocated_load_segments'],physical['resident_roots']),controls)
        loads=copy.deepcopy(physical['allocated_load_segments'])
        for row in loads:
            if row['flags']==6:row['flags']=7
        reject('writable-root-executable',lambda:runtime.callback_finish_physical_views(symbols,loads,physical['resident_roots']),controls)
        expected_controls=3+2*(len(binding['parts'])+4)+len(transport.LABELS)+len(physical_names)+3+1
        assert len(controls)==expected_controls and len({r['name'] for r in controls})==len(controls)
        assert owner.identity(runtime_report)==report['runtime_report']
        for name,path in zip(('linked','image'),paths,strict=True):assert owner.identity(path)==built['executable'][name]
        for name,receipt in built['source_inputs'].items():assert owner.identity(ROOT/name)==receipt
        report.update(status='PASS',native_object_count=98,current_runtime_native_object_count=100,
            preserved_predecessor_objects=97,assembly_call_sites=len(built['native_call_binding']),
            rejected_controls=len(controls),controls=controls,native_report=layer['callback_dispatch_report'],
            transport=binding,physical=views,original_finish_provider_shared_without_recompilation=True,
            all_predecessor_objects_unchanged=True,complete_two_object_text_and_metadata_bound=True,
            source_inputs=built['source_inputs'])
    except BaseException as error:report['error']=repr(error);raise
    finally:(output/'report.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
    return report


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--runtime-report',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args();report=run(args.runtime_report,args.output)
    print(json.dumps({key:report[key] for key in ('status','native_object_count','preserved_predecessor_objects','rejected_controls')}))
