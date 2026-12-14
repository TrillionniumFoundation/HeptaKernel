#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind callback observations to original capture scalars, roots and stack proof."""
from __future__ import annotations
import argparse,copy,json,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('Callback-observation runtime qualification requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import build_disk_init_runtime as runtime
import disk_init_callback_observe_runtime_build_support as owner

def callback_observe_layer(current):
    if current['schema']==owner.SCHEMA:return current
    receipt=current['preserved_callback_observe_runtime_report'];raw=Path(receipt['path']).read_bytes()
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
    report=dict(schema='heptakernel.disk-init-callback-observe-runtime-binding-test.v1',status='FAIL',
        native_executions=0,provider_executions=0,qemu_boots=0,changed_image_executions=0,
        runtime_qualified=False,full_linux_acceptance='HOLD',
        runtime_report=owner.identity(args.runtime_report.resolve()),output=str(out))
    try:
        built=json.loads(args.runtime_report.read_bytes());runtime.verify_runtime(built)
        layer=callback_observe_layer(built['native']);owner.verify_build(layer)
        predecessor=owner.read_preserved_runtime(layer);assert predecessor['linked_object_count']==94
        assert layer['linked_object_count']==95 and layer['object_paths'][:94]==predecessor['object_paths']
        assert layer['object_sha256'][:94]==predecessor['object_sha256']
        assert layer['ordinary_graph_sizes']==predecessor['ordinary_graph_sizes']+[1]
        assert layer['bootcall_image_inventory']['bootcall_objects']==predecessor['bootcall_image_inventory']['bootcall_objects']
        assert len(layer['bootcall_image_inventory']['bootcall_objects'])==3
        part=layer['callback_observe'];owner.component.verify(part)
        assert owner.component.source_binding()['source']['sha256']=='492c14df8e9f25c7ef1e2d173a10608c4d95d28720902b7a7ce8607ed2a9b287'
        assert part['native_object_count']==1 and part['external_provider_count']==0
        assert (part['graph']['prelink']['objects'],part['graph']['prelink']['records'],
            part['graph']['prelink']['relocations'],part['graph']['prelink']['object_capacity'])==(1,1,0,24)
        assert part['caller']['empty_PATH_identical_compiles']==2
        physical=built['physical_binding'];symbols=physical['symbols']
        paths=[Path(built['executable'][key]['path']) for key in ('linked','image')]
        binding=runtime.callback_observe_binding(*paths,symbols)
        assert binding==built['native_callback_observe_binding']
        assert binding['root_bytes']==[512,8] and binding['machine_argument_words']==6
        assert binding['scalar_bits']==binding['status_bits']==64
        assert binding['scalar_registers']==dict(frame='r8',callback_rsp='r9')
        assert binding['publication_order']==['captured_slot_frame','runtime_frame','runtime_callback_rsp','wrapped_callback_count','publish_phase12']
        assert binding['callback_observations_owned_by_hia']
        assert not binding['assembly_callback_observation_publications'] and not binding['assembly_callback_count_and_phase_publications']
        assert binding['callback_rsp_from_before_observer_call']
        assert binding['original_register_save_and_alignment_retained']
        assert binding['original_frame_bridge_arguments_retained'] and binding['full_width_refusal_before_bridge']
        assert binding['syscall_exit_stack_proof_required'] and binding['observer_call_peak_must_be_included']
        assert not binding['architecture_entry_qualified'] and not binding['ordinary_user_return_qualified']
        views=runtime.callback_observe_physical_views(symbols,physical['allocated_load_segments'],physical['resident_roots'])
        assert views==physical['native_callback_observe_containment'] and views['views']==physical['native_callback_observe_views']
        assert views['runtime_root']['name']=='exec_fetch_context' and views['runtime_root']['bytes']==512
        assert views['captured_slot_root']['name']=='captured_frame' and views['captured_slot_root']['bytes']==8
        assert views['runtime_fields']==dict(phase=16,callback_count=32,callback_rsp=184,frame=192)
        assert views['runtime_preserved_regions']==[[0,16],[24,8],[40,144],[200,312]] and views['preserved_runtime_bytes']==480
        assert views['scalar_locations']==dict(frame=symbols['syscall_top']-160,callback_rsp=symbols['syscall_top']-224)
        assert views['scalar_locations_require_actual_native_capture_and_callback_proof']
        assert views['frame_root_is_not_dereferenced_by_observer']
        assert views['pt_load_flags']==6 and views['all_four_active_stacks_excluded']
        assert views['roots_pairwise_disjoint'] and views['new_resident_roots']==0
        proof=owner.linked_binding(layer,*paths,bootcall_objects=built['native']['bootcall_image_inventory'])
        assert proof['total_native_object_count']==95 and proof['callback_observe_existing_objects_unchanged']==94
        assert all(len(row['native'])==95 for row in proof['images'])
        assert proof['callback_observe_closed_graph_objects']==1 and proof['callback_observe_external_provider_count']==0
        assert proof['callback_observe_bootcall_objects_added']==0
        assert proof['explicit_image_native_object_count']==built['native']['linked_object_count'] and proof['explicit_image_bootcall_object_count']==3
        assert built['syscall_stack_bytes']==262144 and built['syscall_exit_stack_bound_required']
        stack=built['syscall_exit_stack_proof']
        assert stack['actual_exit_kind']=='hia-exit-publish-v1' and stack['initial_stack_bytes']==224
        assert stack['schema']=='heptakernel.disk-init-syscall-exit-stack-proof.v3'
        assert stack['actual_callback_kind']=='hia-callback-observe-v1'
        assert stack['observer_transitive_bound_bytes']>0
        assert stack['component_bounds']['callback_observation']==224+8+stack['observer_transitive_bound_bytes']
        assert stack['initial_stack_bytes_derived_from_actual_instructions']
        assert stack['captured_frame_bytes']==160 and stack['callback_entry_debt']==168
        assert stack['callback_local_bytes']==56 and stack['all_reachable_native_calls_analyzed']
        assert stack['publisher_transitive_bound_bytes']>0 and stack['same_stack_fail_stop_bound']
        assert stack['required_stack_bytes']==3*stack['maximum_stack_bytes']+4096<=262144
        assert not stack['runtime_qualified'] and not stack['irq_or_nested_entry_qualified']
        assert len(built['native_call_binding'])==len(runtime.CALLS)==25
        inputs={name:row for name,row in built['source_inputs'].items()}
        controls=[]
        for name,change in (
            ('missing-predecessor',lambda x:x.pop('preserved_exit_publish_runtime_report')),
            ('predecessor-sha',lambda x:x['preserved_exit_publish_runtime_report'].update(sha256='0'*64)),
            ('predecessor-bytes',lambda x:x['preserved_exit_publish_runtime_report'].update(bytes=x['preserved_exit_publish_runtime_report']['bytes']+1)),
            ('predecessor-path',lambda x:x['preserved_exit_publish_runtime_report'].update(path=str(out/'wrong-report.json'))),
            ('embedded-predecessor',lambda x:x.update(preserved_exit_publish_runtime_native={})),
            ('predecessor-storage',lambda x:x.update(callback_observe_predecessor_storage='unchecked-json'))):
            changed=copy.deepcopy(layer);change(changed)
            reject(name,lambda:owner.read_preserved_runtime(changed),controls)
        assert len(controls)==6
        def swapped(row):
            row['object_paths'][0],row['object_paths'][1]=row['object_paths'][1],row['object_paths'][0]
            row['object_sha256'][0],row['object_sha256'][1]=row['object_sha256'][1],row['object_sha256'][0]
        for name,change in (
            ('omitted-caller',lambda x:x['object_paths'].pop()),
            ('reordered-original-prefix',swapped),
            ('replaced-original-object',lambda x:x['object_sha256'].__setitem__(0,'0'*64)),
            ('duplicate-native-object',lambda x:x['object_paths'].append(x['object_paths'][-1])),
            ('wrong-new-native-count',lambda x:x.update(new_native_object_count=2)),
            ('missing-one-object-gate',lambda x:x['ordinary_graph_sizes'].pop()),
            ('lost-hia-ownership',lambda x:x.update(callback_observations_owned_by_hia=False)),
            ('assembly-record-copy',lambda x:x.update(assembly_callback_observation_publications=True)),
            ('assembly-phase-publication',lambda x:x.update(assembly_callback_count_and_phase_publications=True)),
            ('composition-omits-ordinary-caller',lambda x:x['bootcall_image_inventory']['native_objects'].pop()),
            ('invented-bootcall-addition',lambda x:x.update(callback_observe_bootcall_objects_added=1)),
            ('omitted-runtime-source',lambda x:x['source_inputs'].pop(str(Path(owner.__file__).resolve())))):
            changed=copy.deepcopy(layer);change(changed)
            reject(name,lambda:owner.verify_build(changed),controls)
        assert len(controls)==18
        for name,change in (
            ('caller-object-hash',lambda x:x['caller'].update(object_sha256='0'*64)),
            ('caller-source-hash',lambda x:x['caller'].update(source_sha256='0'*64)),
            ('compiler-hash',lambda x:x['compilers']['disjoint'].update(sha256='0'*64)),
            ('omitted-source',lambda x:x['source_inputs'].pop('src/disk_init_callback_observe.hepta')),
            ('extra-source',lambda x:x['source_inputs'].update({'tests/test_disk_init_callback_observe_runtime_binding.py':owner.identity(Path(__file__).resolve())})),
            ('wrong-source-profile',lambda x:x['binding']['contract'].update(profile='hepta.hia.program.bootcall.v1')),
            ('larger-native-gate',lambda x:x['graph']['prelink'].update(object_capacity=32)),
            ('extra-gate-object',lambda x:x['graph']['prelink'].update(objects=2)),
            ('extra-abi-record',lambda x:x['graph']['prelink'].update(records=2)),
            ('invented-provider-call',lambda x:x['graph']['prelink'].update(relocations=1))):
            changed=copy.deepcopy(part);change(changed)
            reject(name,lambda:owner.component.verify(changed),controls)
        assert len(controls)==28
        site=symbols['callback_observe_arguments_site'];returned=symbols['callback_observe_call_return']
        prefix=symbols['syscall_callback'];bridge=symbols['bridge_arguments_site']
        targets=[('callback-first-save',prefix,1),('callback-r12-save',prefix+3,1),
            ('callback-r15-save',prefix+9,1),('callback-alignment',prefix+13,1),('callback-direction',prefix+14,1),
            ('frame-scalar-width',site,8),('frame-scalar-register',site+2,1),
            ('rsp-scalar-width',site+3,8),('rsp-scalar-register',site+5,1),
            ('runtime-base',site+9,1),('runtime-register',site+8,1),('runtime-length',site+14,1),
            ('captured-slot-base',site+21,1),('captured-slot-register',site+20,1),('captured-slot-length',site+26,1),
            ('caller-target',symbols['callback_observe_call_site']+1,1),
            ('guard-width',returned,8),('guard-register',returned+2,1),
            ('guard-condition',returned+4,1),('guard-target',returned+5,1),
            ('bridge-frame-root',bridge+3,1),('bridge-frame-length',bridge+8,1),
            ('bridge-user-root',bridge+13,1),('bridge-user-length',bridge+18,1),
            ('bridge-context-root',bridge+25,1),('bridge-context-length',bridge+31,1)]
        assert len(targets)==26
        parsed=[runtime.elf(path.read_bytes()) for path in paths]
        for index,(path,image) in enumerate(zip(paths,parsed,strict=True)):
            original=path.read_bytes();text=image['sections']['.text']
            def corrupt(label,address,mask=1):
                raw=bytearray(original);offset=text['offset']+address-text['address']
                assert text['offset']<=offset<text['offset']+text['size']
                raw[offset]^=mask;target=out/(str(image['bits'])+'-'+label+'.elf')
                target.write_bytes(raw);return target
            for label,address,mask in targets:
                target=corrupt(label,address,mask);pair=list(paths);pair[index]=target
                reject(str(image['bits'])+'-'+label,lambda:runtime.callback_observe_binding(*pair,symbols),controls)
            row=proof['callback_observe_graph_native_text'][owner.EXPORT]
            target=corrupt('complete-caller-text',row['text_base'])
            reject(str(image['bits'])+'-complete-caller-text',
                lambda:owner.callback_observe_graph_text_binding(layer,runtime.elf(target.read_bytes())),controls)
        assert len(controls)==82
        for label,name,delta in (
            ('runtime-alias','runtime_state',8),('runtime-upper-bound','exec_fetch_context_end',1),
            ('captured-slot-offset','captured_frame',8),('captured-slot-parent-end','user_context_end',8),
            ('user-context-parent','user_context',8),('irq-stack-extent','irq_top',16),
            ('syscall-stack-upper-bound','syscall_top',16),('syscall-stack-lower-bound','syscall_stack',16),
            ('fault-stack-extent','fault_top',8),('boot-stack-extent','boot_top',8)):
            changed=dict(symbols);changed[name]+=delta
            reject(label,lambda:runtime.callback_observe_physical_views(changed,
                physical['allocated_load_segments'],physical['resident_roots']),controls)
        def missing_runtime(roots,loads):
            roots[:]=[row for row in roots if row['name']!='exec_fetch_context']
        def missing_slot(roots,loads):
            roots[:]=[row for row in roots if row['name']!='captured_frame']
        def wrong_permission(roots,loads):
            next(row for row in loads if row['flags']==6)['flags']=7
        def invented_root(roots,loads):
            roots.append(dict(name='callback_observe_slot',start=symbols['captured_frame'],
                end=symbols['captured_frame']+8,bytes=8,kind='mutable'))
        for name,change in (('missing-runtime-owner',missing_runtime),('missing-captured-slot-owner',missing_slot),
                ('writable-executable-root',wrong_permission),('invented-resident-slot-root',invented_root)):
            roots=copy.deepcopy(physical['resident_roots']);loads=copy.deepcopy(physical['allocated_load_segments'])
            change(roots,loads)
            reject(name,lambda:runtime.callback_observe_physical_views(symbols,loads,roots),controls)
        assert len(controls)==len({row['name'] for row in controls})==96
        runtime.verify_runtime(built)
        assert owner.identity(args.runtime_report.resolve())==report['runtime_report']
        assert all(owner.identity(ROOT/name)==row for name,row in inputs.items())
        assert all(owner.identity(row['path'])==row for row in built['tools'].values())
        assert all(owner.identity(built['executable'][key]['path'])==built['executable'][key]
                   for key in ('linked','image'))
        artifacts={str(path.relative_to(out)):owner.identity(path) for path in sorted(out.iterdir()) if path.is_file()}
        owner.write_json(out/'artifacts.json',artifacts)
        assert all(owner.identity(out/name)==row for name,row in artifacts.items())
        report.update(status='PASS',rejection_controls=96,controls=controls,
            linked_native_objects=95,preserved_original_native_objects=94,
            ordinary_closed_graph_objects=1,new_bootcall_objects=0,
            complete_source_object_and_loaded_text_bound=True,root_bytes=[512,8],
            all_original_sources_tools_and_images_reread=True,physical_binding=views,transport_binding=binding,
            syscall_exit_stack_proof_recomputed=True,syscall_stack_bytes=262144,
            initial_callback_debt=224,observer_transitive_bound_bytes=stack['observer_transitive_bound_bytes'],
            actual_callback_kind=stack['actual_callback_kind'],maximum_syscall_stack_bytes=stack['maximum_stack_bytes'],
            required_syscall_stack_bytes=stack['required_stack_bytes'],
            preserved_process_guest_campaign='tests/test_disk_init_process.py',
            artifact_manifest=owner.identity(out/'artifacts.json'))
    except BaseException as error:report['error']=repr(error);raise
    finally:owner.write_json(out/'report.json',report)
    print(json.dumps({key:report[key] for key in ('status','rejection_controls','linked_native_objects',
        'root_bytes','required_syscall_stack_bytes','native_executions','qemu_boots','runtime_qualified')}))

if __name__=='__main__':main()
