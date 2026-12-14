#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind terminal publication to its original process owner, roots and stack proof."""
from __future__ import annotations
import argparse,copy,json,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('Exit-publication runtime qualification requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import build_disk_init_runtime as runtime
import disk_init_exit_publish_runtime_build_support as owner

def exit_publish_layer(current):
    if current['schema']==owner.SCHEMA:return current
    receipt=current['preserved_exit_publish_runtime_report'];raw=Path(receipt['path']).read_bytes()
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
    report=dict(schema='heptakernel.disk-init-exit-publish-runtime-binding-test.v1',status='FAIL',
        native_executions=0,provider_executions=0,qemu_boots=0,changed_image_executions=0,
        runtime_qualified=False,full_linux_acceptance='HOLD',
        runtime_report=owner.identity(args.runtime_report.resolve()),output=str(out))
    try:
        built=json.loads(args.runtime_report.read_bytes());runtime.verify_runtime(built)
        layer=exit_publish_layer(built['native']);owner.verify_build(layer)
        predecessor=owner.read_preserved_runtime(layer);assert predecessor['linked_object_count']==93
        assert layer['linked_object_count']==94 and layer['object_paths'][:93]==predecessor['object_paths']
        assert layer['object_sha256'][:93]==predecessor['object_sha256']
        assert layer['ordinary_graph_sizes']==predecessor['ordinary_graph_sizes']+[1]
        assert layer['bootcall_image_inventory']['bootcall_objects']==predecessor['bootcall_image_inventory']['bootcall_objects']
        assert len(layer['bootcall_image_inventory']['bootcall_objects'])==3
        part=layer['exit_publish'];owner.component.verify(part)
        assert owner.component.source_binding()['source']['sha256']=='7a1e17eec4015544fb00465dda09c5227d4798acbd3151f55d769859623b876a'
        assert part['native_object_count']==1 and part['external_provider_count']==0
        assert (part['graph']['prelink']['objects'],part['graph']['prelink']['records'],
            part['graph']['prelink']['relocations'],part['graph']['prelink']['object_capacity'])==(1,1,0,24)
        assert part['caller']['empty_PATH_identical_compiles']==2
        physical=built['physical_binding'];symbols=physical['symbols']
        paths=[Path(built['executable'][key]['path']) for key in ('linked','image')]
        binding=runtime.exit_publish_binding(*paths,symbols)
        assert binding==built['native_exit_publish_binding']
        assert binding['root_bytes']==[32,512] and binding['terminal_selector_u64']==16
        assert binding['terminal_status_bits']==binding['copy_bits']==64
        assert binding['publication_order']==['copy_full_exit_status','copy_full_terminating_syscall','publish_phase16']
        assert binding['terminal_exit_publication_owned_by_hia']
        assert not binding['assembly_exit_record_copy'] and not binding['assembly_terminal_phase_publication']
        assert binding['original_descriptor_cleanup_and_process_record_owner_unchanged']
        assert binding['original_CLI_HLT_loop_retained'] and binding['no_user_return_after_terminal_status']
        assert binding['shape_refusal_routes_to_original_fail_stop'] and binding['syscall_exit_stack_proof_required']
        views=runtime.exit_publish_physical_views(symbols,physical['allocated_load_segments'],physical['resident_roots'])
        assert views==physical['native_exit_publish_containment'] and views['views']==physical['native_exit_publish_views']
        assert views['process_parent']['name']=='system_context' and views['process_parent']['bytes']==122880
        assert views['process_offset_in_system_context']==79280 and views['process_offset_in_frame_bridge']==13680
        assert views['runtime_root']['name']=='exec_fetch_context' and views['runtime_root']['bytes']==512
        assert views['process_fields']==dict(state=0,exit_status=8,terminating_syscall=16,cleanup_status=24)
        assert views['runtime_fields']==dict(phase=16,exit_status=216,terminating_syscall=224)
        assert views['runtime_preserved_regions']==[[0,16],[24,192],[232,280]] and views['preserved_runtime_bytes']==488
        assert views['pt_load_flags']==6 and views['all_four_active_stacks_excluded']
        assert views['roots_pairwise_disjoint'] and views['new_resident_roots']==0
        proof=owner.linked_binding(layer,*paths,bootcall_objects=built['native']['bootcall_image_inventory'])
        assert proof['total_native_object_count']==94 and proof['exit_publish_existing_objects_unchanged']==93
        assert all(len(row['native'])==94 for row in proof['images'])
        assert proof['exit_publish_closed_graph_objects']==1 and proof['exit_publish_external_provider_count']==0
        assert proof['exit_publish_bootcall_objects_added']==0
        assert proof['explicit_image_native_object_count']==built['native']['linked_object_count'] and proof['explicit_image_bootcall_object_count']==3
        assert built['syscall_stack_bytes']==262144 and built['syscall_exit_stack_bound_required']
        stack=built['syscall_exit_stack_proof']
        assert stack['actual_exit_kind']=='hia-exit-publish-v1' and stack['initial_stack_bytes']==224
        assert stack['initial_stack_bytes_derived_from_actual_instructions']
        assert stack['captured_frame_bytes']==160 and stack['callback_entry_debt']==168
        assert stack['callback_local_bytes']==56 and stack['all_reachable_native_calls_analyzed']
        assert stack['publisher_transitive_bound_bytes']>0 and stack['same_stack_fail_stop_bound']
        assert stack['required_stack_bytes']==3*stack['maximum_stack_bytes']+4096<=262144
        assert not stack['runtime_qualified'] and not stack['irq_or_nested_entry_qualified']
        assert len(built['native_call_binding'])==len(runtime.CALLS)
        inputs={name:row for name,row in built['source_inputs'].items()}
        controls=[]
        for name,change in (
            ('missing-predecessor',lambda x:x.pop('preserved_stop_start_runtime_report')),
            ('predecessor-sha',lambda x:x['preserved_stop_start_runtime_report'].update(sha256='0'*64)),
            ('predecessor-bytes',lambda x:x['preserved_stop_start_runtime_report'].update(bytes=x['preserved_stop_start_runtime_report']['bytes']+1)),
            ('predecessor-path',lambda x:x['preserved_stop_start_runtime_report'].update(path=str(out/'wrong-report.json'))),
            ('embedded-predecessor',lambda x:x.update(preserved_stop_start_runtime_native={})),
            ('predecessor-storage',lambda x:x.update(exit_publish_predecessor_storage='unchecked-json'))):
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
            ('lost-hia-ownership',lambda x:x.update(terminal_exit_publication_owned_by_hia=False)),
            ('assembly-record-copy',lambda x:x.update(assembly_exit_record_copy=True)),
            ('assembly-phase-publication',lambda x:x.update(assembly_terminal_phase_publication=True)),
            ('composition-omits-ordinary-caller',lambda x:x['bootcall_image_inventory']['native_objects'].pop()),
            ('invented-bootcall-addition',lambda x:x.update(exit_publish_bootcall_objects_added=1)),
            ('omitted-runtime-source',lambda x:x['source_inputs'].pop(str(Path(owner.__file__).resolve())))):
            changed=copy.deepcopy(layer);change(changed)
            reject(name,lambda:owner.verify_build(changed),controls)
        assert len(controls)==18
        for name,change in (
            ('caller-object-hash',lambda x:x['caller'].update(object_sha256='0'*64)),
            ('caller-source-hash',lambda x:x['caller'].update(source_sha256='0'*64)),
            ('compiler-hash',lambda x:x['compilers']['disjoint'].update(sha256='0'*64)),
            ('omitted-source',lambda x:x['source_inputs'].pop('src/disk_init_exit_publish.hepta')),
            ('extra-source',lambda x:x['source_inputs'].update({'tests/test_disk_init_exit_publish_runtime_binding.py':owner.identity(Path(__file__).resolve())})),
            ('wrong-source-profile',lambda x:x['binding']['contract'].update(profile='hepta.hia.program.bootcall.v1')),
            ('larger-native-gate',lambda x:x['graph']['prelink'].update(object_capacity=32)),
            ('extra-gate-object',lambda x:x['graph']['prelink'].update(objects=2)),
            ('extra-abi-record',lambda x:x['graph']['prelink'].update(records=2)),
            ('invented-provider-call',lambda x:x['graph']['prelink'].update(relocations=1))):
            changed=copy.deepcopy(part);change(changed)
            reject(name,lambda:owner.component.verify(changed),controls)
        assert len(controls)==28
        site=symbols['exit_publish_arguments_site'];returned=symbols['exit_publish_call_return']
        selection=symbols['nonblock_end_call_return'];selector=bytes.fromhex(binding['terminal_selector_bytes_hex'])
        branch_operand=selection+(5 if selector[4]==0x74 else 6)
        targets=[('process-base',site+3,1),('process-register',site+2,1),
            ('process-length',site+8,1),('runtime-base',site+15,1),('runtime-register',site+14,1),
            ('runtime-length',site+20,1),('caller-target',symbols['exit_publish_call_site']+1,1),
            ('guard-width',returned,8),('guard-register',returned+2,1),
            ('guard-condition',returned+4,1),('guard-target',returned+5,1),
            ('terminal-cli',symbols['exit_publish_guard_return'],1),('terminal-halt',symbols['process_halt'],1),
            ('halt-loop-opcode',symbols['process_halt']+1,1),('halt-loop-target',symbols['process_halt']+2,1),
            ('terminal-status-selector',selection+3,1),('terminal-branch-condition',selection+4,1),
            ('terminal-branch-target',branch_operand,1)]
        assert len(targets)==18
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
                reject(str(image['bits'])+'-'+label,lambda:runtime.exit_publish_binding(*pair,symbols),controls)
            row=proof['exit_publish_graph_native_text'][owner.EXPORT]
            target=corrupt('complete-caller-text',row['text_base'])
            reject(str(image['bits'])+'-complete-caller-text',
                lambda:owner.exit_publish_graph_text_binding(layer,runtime.elf(target.read_bytes())),controls)
        assert len(controls)==66
        for label,name,delta in (
            ('process-offset','process_state',8),('frame-parent-offset','frame_bridge_context',8),
            ('process-upper-bound','frame_bridge_context_end',8),('system-parent','system_context',4096),
            ('runtime-alias','runtime_state',8),('runtime-upper-bound','exec_fetch_context_end',1),
            ('boot-stack-extent','boot_top',8),('syscall-stack-extent','syscall_top',16),
            ('irq-stack-extent','irq_top',8),('fault-stack-extent','fault_top',8)):
            changed=dict(symbols);changed[name]+=delta
            reject(label,lambda:runtime.exit_publish_physical_views(changed,
                physical['allocated_load_segments'],physical['resident_roots']),controls)
        def missing_parent(roots,loads):
            roots[:]=[row for row in roots if row['name']!='system_context']
        def shifted_runtime(roots,loads):
            next(row for row in roots if row['name']=='exec_fetch_context')['start']+=8
        def wrong_permission(roots,loads):
            next(row for row in loads if row['flags']==6)['flags']=7
        def invented_root(roots,loads):
            roots.append(dict(name='exit_publish_process',start=symbols['process_state'],
                end=symbols['process_state']+32,bytes=32,kind='mutable'))
        for name,change in (('missing-system-parent',missing_parent),('shifted-runtime-root',shifted_runtime),
                ('writable-executable-root',wrong_permission),('invented-resident-process-root',invented_root)):
            roots=copy.deepcopy(physical['resident_roots']);loads=copy.deepcopy(physical['allocated_load_segments'])
            change(roots,loads)
            reject(name,lambda:runtime.exit_publish_physical_views(symbols,loads,roots),controls)
        assert len(controls)==len({row['name'] for row in controls})==80
        runtime.verify_runtime(built)
        assert owner.identity(args.runtime_report.resolve())==report['runtime_report']
        assert all(owner.identity(ROOT/name)==row for name,row in inputs.items())
        assert all(owner.identity(row['path'])==row for row in built['tools'].values())
        assert all(owner.identity(built['executable'][key]['path'])==built['executable'][key]
                   for key in ('linked','image'))
        artifacts={str(path.relative_to(out)):owner.identity(path) for path in sorted(out.iterdir()) if path.is_file()}
        owner.write_json(out/'artifacts.json',artifacts)
        assert all(owner.identity(out/name)==row for name,row in artifacts.items())
        report.update(status='PASS',rejection_controls=80,controls=controls,
            linked_native_objects=94,preserved_original_native_objects=93,
            ordinary_closed_graph_objects=1,new_bootcall_objects=0,
            complete_source_object_and_loaded_text_bound=True,root_bytes=[32,512],
            all_original_sources_tools_and_images_reread=True,physical_binding=views,transport_binding=binding,
            syscall_exit_stack_proof_recomputed=True,syscall_stack_bytes=262144,
            initial_callback_debt=224,maximum_syscall_stack_bytes=stack['maximum_stack_bytes'],
            required_syscall_stack_bytes=stack['required_stack_bytes'],
            preserved_process_guest_campaign='tests/test_disk_init_process.py',
            artifact_manifest=owner.identity(out/'artifacts.json'))
    except BaseException as error:report['error']=repr(error);raise
    finally:owner.write_json(out/'report.json',report)
    print(json.dumps({key:report[key] for key in ('status','rejection_controls','linked_native_objects',
        'root_bytes','required_syscall_stack_bytes','native_executions','qemu_boots','runtime_qualified')}))

if __name__=='__main__':main()
