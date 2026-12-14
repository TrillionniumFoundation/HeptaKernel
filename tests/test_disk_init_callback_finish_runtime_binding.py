#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind ordinary completion using claims only; never execute changed images."""
from __future__ import annotations
import argparse,copy,json,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('Callback completion binding requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import build_disk_init_runtime as runtime
import disk_init_callback_finish_runtime_build_support as owner
import disk_init_callback_finish_binding as completion
import check_disk_init_syscall_exit_stack as syscall_stack

def callback_finish_layer(current):
    if current['schema']==owner.SCHEMA:return current
    receipt=current['preserved_callback_finish_runtime_report']
    raw=Path(receipt['path']).read_bytes()
    assert len(raw)==receipt['bytes'] and owner.sha(raw)==receipt['sha256']
    result=json.loads(raw);assert result['schema']==owner.SCHEMA
    return result

def reject(name,action,controls):
    try:action()
    except (AssertionError,KeyError,ValueError) as error:
        controls.append(dict(name=name,status='REJECT',exception=type(error).__name__,reason=str(error)))
    else:raise AssertionError(('changed completion claim accepted',name))

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--runtime-report',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args();out=args.output.resolve();out.mkdir(parents=True,exist_ok=False)
    report=dict(schema='heptakernel.disk-init-callback-finish-runtime-binding-test.v1',status='FAIL',
        output=str(out),runtime_report=owner.identity(args.runtime_report.resolve()),
        native_executions=0,provider_executions=0,qemu_boots=0,guest_executions=0,
        privileged_host_executions=0,changed_image_executions=0,machine_code_mutation_controls=0,
        illegal_memory_probes=0,protected_memory_probes=0,runtime_qualified=False,
        ordinary_user_return_qualified=False,intermediate_publication_order_observed=False,
        full_linux_acceptance='HOLD')
    try:
        built=json.loads(args.runtime_report.read_bytes());runtime.verify_runtime(built)
        layer=callback_finish_layer(built['native']);owner.verify_build(layer)
        old=owner.read_preserved_runtime(layer)
        assert old['linked_object_count']==97 and layer['linked_object_count']==98
        part=layer['callback_finish'];owner.component.verify(part)
        assert layer['object_paths']==old['object_paths']+[part['caller']['path']]
        assert layer['object_sha256']==old['object_sha256']+[part['caller']['object_sha256']]
        assert layer['ordinary_graph_sizes']==old['ordinary_graph_sizes']+[1]
        assert layer['bootcall_image_inventory']['bootcall_objects']==old['bootcall_image_inventory']['bootcall_objects']
        assert len(layer['bootcall_image_inventory']['bootcall_objects'])==3
        gate=part['graph']['prelink']
        assert (gate['objects'],gate['records'],gate['relocations'],gate['object_capacity'])==(1,1,0,24)
        assert part['caller']['empty_PATH_identical_compiles']==2
        assert part['binding']['source']['sha256']==completion.SOURCE_SHA256
        assert part['binding']['abi']['sha256']==completion.ABI_SHA256
        physical=built['physical_binding'];s=physical['symbols']
        paths=[Path(built['executable'][name]['path']) for name in ('linked','image')]
        transport=runtime.callback_finish_binding(*paths,s)
        assert transport==built['native_callback_finish_binding']
        assert transport['root_bytes']==[160,512] and transport['machine_argument_words']==5
        assert transport['bytes']==63 and transport['selector']['status_bits']==64
        assert transport['selector']['normal_completion_requires_zero']
        assert transport['selector']['active_sidecar_owner_preserved']
        assert transport['component_zero_status_is_not_architectural_return']
        assert transport['captured_pointer_reload_after_success'] and transport['full_width_status_guard_before_unwind']
        assert transport['architectural_return_register']=='rax' and transport['architectural_return_source']=='captured_frame'
        assert transport['original_register_restore_order']==['r15','r14','r13','r12','rbp','rbx']
        assert transport['derived_restore_bytes']==56 and transport['derived_before_ret_bytes']==168
        assert transport['derived_after_ret_bytes']==160
        parts={row['name']:row for row in transport['parts']}
        assert parts['frame_address_scalar']['hex']=='4989f8'
        assert parts['completion_status_guard']['bytes']==9
        assert parts['reload_captured_pointer']['bytes']==7
        assert parts['callback_ret']['hex']=='c3'
        assert s['callback_finish_call_site']-s['callback_finish_arguments_site']==27
        assert s['callback_finish_call_return']+9==s['callback_finish_guard_return']
        assert s['callback_finish_guard_return']+7==s['callback_finish_frame_reload_return']
        assert s['callback_finish_return_site']+1==s['process_exit']
        views=completion.physical_views(s,physical['allocated_load_segments'],physical['resident_roots'])
        assert views==physical['native_callback_finish_containment']
        assert views['views']==physical['native_callback_finish_views']==[
            dict(name='frame',address=s['syscall_top']-160,bytes=160,readonly=True),
            dict(name='runtime',address=s['exec_fetch_context'],bytes=512,readonly=False)]
        assert views['captured_slot_root']['name']=='captured_frame' and views['captured_slot_bytes']==8
        assert views['raw_parent']['bytes']==262144 and views['new_resident_roots']==0
        assert views['roots_and_slot_pairwise_disjoint'] and views['runtime_and_slot_exclude_all_four_active_stacks']
        assert views['raw_excludes_all_native_call_frames'] and views['raw_excludes_callback_return_and_saved_registers']
        assert views['single_bsp_exclusive_nonreentrant_ownership_required']
        assert views['runtime_preserved_regions']==[[0,16],[24,16],[48,64],[120,80],[208,304]]
        assert views['preserved_runtime_bytes']==480 and views['complete_frame_bytes_preserved']==160
        whole=owner.linked_binding(layer,*paths,bootcall_objects=built['native']['bootcall_image_inventory'])
        assert whole['total_native_object_count']==98
        assert whole['explicit_image_native_object_count']==built['native']['linked_object_count']
        row=whole['callback_finish_graph_native_text'][owner.EXPORT]
        assert set(row['exports'])=={owner.EXPORT} and row['complete_single_export_object_bound']
        assert len(row['abi_records'])==1 and not row['relocations']
        assert all(len(image['native'])==98 for image in whole['images'])
        proof=syscall_stack.prove(built['executable'],physical,
            expected_completion_kind=syscall_stack.COMPLETION_KINDS[1])
        assert proof==built['syscall_exit_stack_proof']
        assert proof['schema']=='heptakernel.disk-init-syscall-exit-stack-proof.v4'
        assert proof['expected_completion_kind']==proof['actual_completion_kind']=='hia-callback-finish-v1'
        assert proof['actual_exit_kind']=='hia-exit-publish-v1'
        assert proof['actual_callback_kind']=='hia-callback-observe-v1'
        assert proof['actual_nonblock_kind']=='hia-nonblock-bracket-v1'
        assert proof['captured_frame_bytes']==160 and proof['callback_entry_debt']==168
        assert proof['callback_local_bytes']==56 and proof['initial_stack_bytes']==224
        measured=proof['completion_transitive_bound_bytes']
        assert measured>0 and proof['component_bounds']['normal_completion']==224+8+measured
        assert proof['completion_binding']['callback_return_target']==proof['entry']['callback_return']
        assert proof['completion_binding']['callback_return_address']==s['syscall_top']-168
        assert proof['normal_callback_returned_frame_address']==s['syscall_top']-160
        assert proof['completion_whole_native_object']['object']['sha256']==part['caller']['object_sha256']
        assert proof['native_regions']==98 and proof['completion_reachable_functions']
        assert proof['maximum_stack_bytes']==max(proof['component_bounds'].values())
        assert proof['required_stack_bytes']==3*proof['maximum_stack_bytes']+4096<=262144
        assert proof['normal_callback_ret_bound'] and not proof['completion_standalone_bound_reused']
        assert not proof['ordinary_user_return_qualified'] and not proof['post_callback_architectural_return_qualified']
        assert proof['sequential_native_call_peaks_combined_by_maximum']
        assert len(built['native_call_binding'])==len(runtime.CALLS)==27
        assert built['fault_stack_proof']['actual_publication_kind']=='hia-fault-publish-v1'
        inputs={str(path.relative_to(ROOT)):owner.identity(path) for path in sorted(runtime.source_paths())}
        for name,receipt in inputs.items():
            target=out/'inputs'/name;target.parent.mkdir(parents=True,exist_ok=True)
            raw=(ROOT/name).read_bytes();assert owner.sha(raw)==receipt['sha256'];target.write_bytes(raw)
        owner.write_json(out/'whole-native-binding.json',whole)
        owner.write_json(out/'syscall-stack-proof.json',proof)
        owner.write_json(out/'physical-binding.json',views)
        owner.write_json(out/'transport-binding.json',transport)
        controls=[]
        def changed(name,edit):
            value=copy.deepcopy(layer);edit(value)
            owner.write_json(out/(name+'.claim.json'),value)
            reject(name,lambda:owner.verify_build(value),controls)
        changed('native-total',lambda x:x.__setitem__('linked_object_count',97))
        changed('predecessor-count',lambda x:x.__setitem__('base_native_object_count',96))
        changed('added-object-count',lambda x:x.__setitem__('new_native_object_count',2))
        changed('missing-completion-path',lambda x:x['object_paths'].pop())
        changed('reordered-prefix',lambda x:x['object_paths'].__setitem__(slice(0,2),x['object_paths'][1::-1]))
        changed('wrong-completion-object-hash',lambda x:x['object_sha256'].__setitem__(-1,'0'*64))
        changed('invented-second-abi-record',lambda x:x['callback_finish']['graph']['prelink'].__setitem__('records',2))
        changed('wrong-completion-export',lambda x:x['exports'].__setitem__('callback_finish','native_disk_init_stop_start'))
        changed('omitted-completion-source',lambda x:x['source_inputs'].pop(str(owner.SOURCE)))
        changed('new-object-is-old-provider',lambda x:x['new_object_paths'].__setitem__(0,x['object_paths'][0]))
        changed('unearned-runtime-credit',lambda x:x.__setitem__('callback_finish_runtime_qualified',True))
        changed('relaxed-native-gate',lambda x:x['callback_finish']['graph']['prelink'].__setitem__('object_capacity',32))
        changed('wrong-source-custody',lambda x:x['callback_finish']['binding']['source'].__setitem__('sha256','0'*64))
        changed('changed-provider-claim',lambda x:x.__setitem__('callback_finish_old_provider_objects_changed',1))
        changed('invented-bootcall-claim',lambda x:x.__setitem__('callback_finish_bootcall_objects_added',1))
        changed('status-is-frame-pointer',lambda x:x.__setitem__('callback_finish_result_is_frame_pointer',True))
        changed('no-pointer-reload-required',lambda x:x.__setitem__('callback_finish_architectural_pointer_reload_required',False))
        changed('unbound-predecessor-receipt',lambda x:x['preserved_fault_publish_runtime_report'].__setitem__('sha256','0'*64))
        assert len(controls)==18
        for name in ('syscall_top','syscall_stack','runtime_state','exec_fetch_context','exec_fetch_context_end',
                     'boot_request','captured_frame','user_context_end','user_context','irq_top',
                     'fault_top','boot_top','irq_stack'):
            symbols=dict(s);symbols[name]+=16
            reject('physical-'+name,lambda:completion.physical_views(symbols,
                physical['allocated_load_segments'],physical['resident_roots']),controls)
        def missing_capture_parent(roots,loads):
            roots[:]=[row for row in roots if row['name']!='syscall_stack']
        def missing_captured_slot(roots,loads):
            roots[:]=[row for row in roots if row['name']!='captured_frame']
        def runtime_width(roots,loads):
            next(row for row in roots if row['name']=='exec_fetch_context')['bytes']-=8
        def executable_root(roots,loads):
            next(row for row in loads if row['flags']==6)['flags']=7
        def invented_frame(roots,loads):
            roots.append(dict(name='callback_finish_frame',start=s['syscall_top']-160,
                end=s['syscall_top'],bytes=160,kind='mutable'))
        def duplicate_slot(roots,loads):
            roots.append(copy.deepcopy(next(row for row in roots if row['name']=='captured_frame')))
        def missing_runtime(roots,loads):
            roots[:]=[row for row in roots if row['name']!='exec_fetch_context']
        for name,edit in (('missing-capture-parent',missing_capture_parent),('missing-captured-slot',missing_captured_slot),
                ('runtime-owner-width',runtime_width),('executable-writable-root',executable_root),
                ('invented-resident-frame',invented_frame),('duplicate-captured-slot',duplicate_slot),
                ('missing-runtime-owner',missing_runtime)):
            roots=copy.deepcopy(physical['resident_roots']);loads=copy.deepcopy(physical['allocated_load_segments'])
            edit(roots,loads)
            reject(name,lambda:completion.physical_views(s,loads,roots),controls)
        assert len(controls)==38
        for name in (*completion.LABELS,completion.EXPORT,'captured_frame','runtime_state','exec_fetch_context',
                     'nonblock_end_call_return','process_exit','fatal_status','bridge_call_return'):
            symbols=dict(s);symbols[name]+=1
            reject('transport-claim-'+name,lambda:runtime.callback_finish_binding(*paths,symbols),controls)
        reject('legacy-completion-cannot-qualify-hia-tail',
            lambda:syscall_stack.prove(built['executable'],physical,
                expected_completion_kind=syscall_stack.COMPLETION_KINDS[0]),controls)
        assert len(controls)==len({row['name'] for row in controls})==53
        runtime.verify_runtime(built)
        assert owner.identity(args.runtime_report.resolve())==report['runtime_report']
        assert all(owner.identity(ROOT/name)==row for name,row in inputs.items())
        assert all(owner.identity(row['path'])==row for row in built['tools'].values())
        assert all(owner.identity(built['executable'][key]['path'])==built['executable'][key] for key in ('linked','image'))
        for path,digest in zip(built['native']['object_paths'],built['native']['object_sha256'],strict=True):
            assert owner.sha(Path(path).read_bytes())==digest
        artifacts={str(path.relative_to(out)):owner.identity(path)
            for path in sorted(out.rglob('*')) if path.is_file()}
        owner.write_json(out/'artifacts.json',artifacts)
        assert all(owner.identity(out/name)==row for name,row in artifacts.items())
        report.update(status='PASS',rejection_controls=53,controls=controls,
            linked_native_objects=98,preserved_original_native_objects=97,new_objects=1,new_abi_records=1,
            ordinary_closed_graph_objects=1,new_bootcall_objects=0,original_provider_objects_changed=0,
            complete_source_object_and_loaded_text_bound=True,root_bytes=[160,512],machine_argument_words=5,
            full_u64_status_guard_before_unwind=True,captured_pointer_reloaded_after_success=True,
            raw_frame_preserved=True,runtime_preserved_bytes=480,new_resident_roots=0,
            all_original_sources_tools_images_and_objects_reread=True,
            physical_binding=views,transport_binding=transport,
            syscall_stack_proof_recomputed=True,syscall_stack_bytes=262144,initial_callback_debt=224,
            completion_native_bound=measured,normal_completion_peak=224+8+measured,
            maximum_syscall_stack_bytes=proof['maximum_stack_bytes'],
            required_syscall_stack_bytes=proof['required_stack_bytes'],
            independent_paths_combined_by_maximum=True,standalone_bound_reused=False,
            normal_callback_ret_bound=True,post_callback_architectural_return_qualified=False,
            static_native_call_sites=27,previous_fault_proof_required=True,
            artifact_manifest=owner.identity(out/'artifacts.json'))
    except BaseException as error:report['error']=repr(error);raise
    finally:owner.write_json(out/'report.json',report)
    print(json.dumps({key:report[key] for key in ('status','rejection_controls','linked_native_objects',
        'root_bytes','normal_completion_peak','required_syscall_stack_bytes','native_executions','qemu_boots','runtime_qualified')}))

if __name__=='__main__':main()
