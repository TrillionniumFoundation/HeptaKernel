#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check exact callback completion transport, live-frame custody and native text."""
from __future__ import annotations
import argparse,copy,json,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('Callback-completion runtime binding requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import build_disk_init_runtime as runtime
import disk_init_callback_finish_runtime_build_support as owner

def callback_finish_layer(current):
    """Select the original 91-object receipt from a later verified runtime."""
    if current['schema']==owner.SCHEMA:
        return current
    receipt=current['preserved_callback_finish_runtime_report']
    path=Path(receipt['path']).resolve()
    raw=path.read_bytes()
    assert receipt==dict(path=str(path),bytes=len(raw),sha256=owner.sha(raw))
    layer=json.loads(raw)
    assert layer['schema']==owner.SCHEMA and layer['status']=='COMPILED'
    assert layer['linked_object_count']==91
    return layer

def reject(name,action,controls):
    try:action()
    except (AssertionError,KeyError,ValueError) as error:
        controls.append(dict(name=name,status='REJECT',exception=type(error).__name__))
    else:raise AssertionError(('changed completion binding accepted',name))

def run(runtime_report,output):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    report=dict(schema='heptakernel.disk-init-callback-finish-runtime-binding.v1',
        status='FAIL',runtime_report=owner.identity(runtime_report),
        native_executions=0,guest_executions=0,runtime_qualified=False,
        full_linux_acceptance='HOLD')
    try:
        built=runtime.verify_runtime(runtime_report);layer=callback_finish_layer(built['native'])
        owner.verify_build(layer)
        assert layer['schema']==owner.SCHEMA and layer['linked_object_count']==91
        previous=owner.read_preserved_runtime(layer)
        assert previous['linked_object_count']==90
        assert layer['object_paths'][:90]==previous['object_paths']
        assert layer['object_sha256'][:90]==previous['object_sha256']
        assert layer['ordinary_graph_sizes']==previous['ordinary_graph_sizes']+[1]
        part=layer['callback_finish'];gate=part['graph']['prelink']
        assert (gate['objects'],gate['records'],gate['relocations'],gate['object_capacity'],gate['code'])==(1,1,0,24,0)
        physical=built['physical_binding'];symbols=physical['symbols']
        paths=[Path(built['executable'][name]['path']) for name in ('linked','image')]
        binding=runtime.callback_finish_binding(*paths,symbols)
        assert binding==built['native_callback_finish_binding']
        views=runtime.callback_finish_physical_views(symbols,physical['allocated_load_segments'],physical['resident_roots'])
        assert views==physical['native_callback_finish_containment']
        stack=built['syscall_exit_stack_proof']
        assert stack['actual_finish_kind']==stack['expected_finish_kind']=='hia-callback-finish-v1'
        assert stack['normal_return_frame_restored'] and stack['ordinary_user_return_stack_bound']
        assert stack['component_bounds']['callback_finish']==224+8+stack['finish_transitive_bound_bytes']
        assert stack['required_stack_bytes']<=stack['configured_stack_bytes']==262144
        assert stack['minimum_capacity_multiple']==3 and stack['additional_reserve_bytes']==4096
        assert views['captured_frame_address']==symbols['syscall_top']-160
        assert views['callback_rsp']==symbols['syscall_top']-224
        assert views['frame_above_callback_saved_registers'] and views['runtime_disjoint_from_all_four_stacks']
        controls=[]
        for label,field,value in (
            ('predecessor-digest','sha256','0'*64),
            ('predecessor-size','bytes',layer['preserved_callback_observe_runtime_report']['bytes']+1),
            ('predecessor-path','path',str(output/'missing.json'))):
            changed=dict(layer)
            changed['preserved_callback_observe_runtime_report']=dict(layer['preserved_callback_observe_runtime_report'])
            changed['preserved_callback_observe_runtime_report'][field]=value
            reject(label,lambda:owner.read_preserved_runtime(changed),controls)
        site=symbols['callback_finish_arguments_site']
        targets=(
            ('captured-frame-pointer',site+3),('frame-length',site+8),
            ('runtime-pointer',site+15),('runtime-length',site+20),
            ('frame-scalar-source',site+26),
            ('native-target',symbols['callback_finish_call_site']+1),
            ('status-width',symbols['callback_finish_call_return']),
            ('status-branch',symbols['callback_finish_call_return']+5),
            ('restored-frame-pointer',symbols['callback_restore_frame_site']+3),
            ('restore-width',symbols['callback_restore_frame_site']),
            ('callback-stack-adjust',symbols['callback_saved_restore_site']+3),
            ('saved-register-restore',symbols['callback_saved_restore_site']+5),
            ('callback-return',symbols['callback_return_site']))
        for index,path in enumerate(paths):
            original=path.read_bytes();image=runtime.elf(original);section=image['sections']['.text']
            for label,address in targets:
                raw=bytearray(original);at=section['offset']+address-section['address']
                assert section['offset']<=at<section['offset']+section['size'];raw[at]^=1
                target=output/f'{image["bits"]}-{label}.elf';target.write_bytes(raw)
                pair=list(paths);pair[index]=target
                reject(f'{image["bits"]}-{label}',lambda:runtime.callback_finish_binding(*pair,symbols),controls)
            row=owner.callback_finish_graph_text_binding(layer,image)[owner.EXPORT]
            raw=bytearray(original);raw[section['offset']+row['text_base']-section['address']]^=1
            target=output/f'{image["bits"]}-native-text.elf';target.write_bytes(raw)
            reject(f'{image["bits"]}-native-text',
                lambda:owner.callback_finish_graph_text_binding(layer,runtime.elf(target.read_bytes())),controls)
            metadata=image['sections']['.hia.abi'];at=row['metadata_offset']+row['metadata_bytes']-1
            assert 0<=at<metadata['size']
            raw=bytearray(original);raw[metadata['offset']+at]^=1
            target=output/f'{image["bits"]}-native-metadata.elf';target.write_bytes(raw)
            reject(f'{image["bits"]}-native-metadata',
                lambda:owner.callback_finish_graph_text_binding(layer,runtime.elf(target.read_bytes())),controls)
        for name in ('callback_finish_arguments_site','callback_finish_call_site',
            'callback_finish_call_return','callback_finish_guard_return','callback_restore_frame_site',
            'callback_saved_restore_site','callback_return_site','callback_return_end',
            'process_exit','captured_frame','exec_fetch_context',owner.EXPORT):
            changed=dict(symbols);changed[name]+=1
            reject('symbol-'+name,lambda:runtime.callback_finish_binding(*paths,changed),controls)
        for name in ('runtime_state','exec_fetch_context','exec_fetch_context_end',
            'captured_frame','syscall_top','syscall_stack'):
            changed=dict(symbols);changed[name]+=8
            reject('physical-'+name,lambda:runtime.callback_finish_physical_views(
                changed,physical['allocated_load_segments'],physical['resident_roots']),controls)
        for stem,size in (('boot',65536),('fault',16384),('syscall',262144),('irq',262144)):
            changed=dict(symbols);changed[stem+'_stack']=symbols['runtime_state']
            changed[stem+'_top']=symbols['runtime_state']+size
            reject('runtime-overlap-'+stem,lambda:runtime.callback_finish_physical_views(
                changed,physical['allocated_load_segments'],physical['resident_roots']),controls)
        loads=copy.deepcopy(physical['allocated_load_segments'])
        for row in loads:
            if row['flags']==6:row['flags']=7
        reject('executable-writable-root',lambda:runtime.callback_finish_physical_views(
            symbols,loads,physical['resident_roots']),controls)
        assert len(controls)==56
        assert owner.identity(runtime_report)==report['runtime_report']
        for name,path in zip(('linked','image'),paths,strict=True):
            assert owner.identity(path)==built['executable'][name]
        for path,digest in zip(layer['object_paths'],layer['object_sha256'],strict=True):
            assert owner.sha(Path(path).read_bytes())==digest
        for name,receipt in built['source_inputs'].items():
            assert owner.identity(runtime.ROOT/name)==receipt
        report.update(status='PASS',native_object_count=91,preserved_predecessor_objects=90,
            rejected_controls=len(controls),controls=controls,transport=binding,physical=views,
            syscall_stack={name:stack[name] for name in ('initial_stack_bytes',
                'maximum_stack_bytes','required_stack_bytes','configured_stack_bytes')},
            component_report=layer['callback_finish_report'],
            native_completion_source=part['binding']['source'],original_provider_objects_unchanged=True)
    except BaseException as error:report['error']=repr(error);raise
    finally:(output/'report.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
    return report

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--runtime-report',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args();report=run(args.runtime_report.resolve(),args.output)
    print(json.dumps({name:report[name] for name in ('status','native_object_count',
        'preserved_predecessor_objects','rejected_controls')}))
if __name__=='__main__':main()

