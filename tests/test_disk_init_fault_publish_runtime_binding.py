#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind the ordinary fault publisher without executing an exception or changed code.

These controls alter receipts, symbol claims and physical-layout claims only.
Both original executable containers and every native object remain immutable.
"""
from __future__ import annotations
import argparse,copy,json,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('Fault publication binding requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import build_disk_init_runtime as runtime
import disk_init_fault_publish_runtime_build_support as owner
import check_disk_init_fault_stack as fault

def fault_publish_layer(current):
    if current['schema']==owner.SCHEMA:return current
    receipt=current['preserved_fault_publish_runtime_report']
    raw=Path(receipt['path']).read_bytes()
    assert len(raw)==receipt['bytes'] and owner.sha(raw)==receipt['sha256']
    result=json.loads(raw);assert result['schema']==owner.SCHEMA
    return result

def reject(name,action,controls):
    try:action()
    except (AssertionError,KeyError,ValueError) as error:
        controls.append(dict(name=name,status='REJECT',exception=type(error).__name__,reason=str(error)))
    else:raise AssertionError(('changed fault publisher claim accepted',name))

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--runtime-report',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args();out=args.output.resolve();out.mkdir(parents=True,exist_ok=False)
    report=dict(schema='heptakernel.disk-init-fault-publish-runtime-binding-test.v1',status='FAIL',
        output=str(out),runtime_report=owner.identity(args.runtime_report.resolve()),
        native_executions=0,provider_executions=0,qemu_boots=0,guest_executions=0,
        actual_fault_entries=0,privileged_host_executions=0,changed_image_executions=0,
        machine_code_mutation_controls=0,illegal_memory_probes=0,protected_memory_probes=0,
        runtime_qualified=False,actual_control_register_reads_observed=False,
        intermediate_publication_order_observed=False,full_linux_acceptance='HOLD')
    try:
        built=json.loads(args.runtime_report.read_bytes());runtime.verify_runtime(built)
        layer=fault_publish_layer(built['native']);owner.verify_build(layer)
        old=owner.read_preserved_runtime(layer)
        assert old['linked_object_count']==96 and layer['linked_object_count']==97
        assert layer['object_paths']==old['object_paths']+[layer['fault_publish']['caller']['path']]
        assert layer['object_sha256']==old['object_sha256']+[layer['fault_publish']['caller']['object_sha256']]
        assert layer['ordinary_graph_sizes']==old['ordinary_graph_sizes']+[1]
        assert layer['bootcall_image_inventory']['bootcall_objects']==old['bootcall_image_inventory']['bootcall_objects']
        assert len(layer['bootcall_image_inventory']['bootcall_objects'])==3
        part=layer['fault_publish'];owner.component.verify(part)
        gate=part['graph']['prelink']
        assert (gate['objects'],gate['records'],gate['relocations'],gate['object_capacity'])==(1,1,0,24)
        assert part['caller']['empty_PATH_identical_compiles']==2
        assert part['binding']['source']['sha256']==owner.component.SOURCE_SHA256
        assert part['binding']['abi']['sha256']==owner.component.ABI_SHA256
        physical=built['physical_binding'];s=physical['symbols']
        paths=[Path(built['executable'][name]['path']) for name in ('linked','image')]
        transport=runtime.fault_publish_binding(*paths,s)
        assert transport==built['native_fault_publish_binding']
        assert transport['root_bytes']==[208,256,512] and transport['machine_argument_words']==6
        assert transport['normal_result_is_diagnostic'] and transport['diagnostic_bits']==64
        assert not transport['status_guard'] and transport['zero_and_negative22_diagnostics_forwarded']
        assert transport['diagnostic_unchanged_to_original_stop_start']
        assert transport['original_fatal_status_entry_debt_restored']
        assert transport['prefix']['bytes']==90
        parts=transport['prefix']['parts']
        assert bytes.fromhex(parts['release_capture']['hex'])==bytes.fromhex('48 83 c4 20')
        assert s['fault_publish_call_return']+4==s['fault_publish_release_return']==s['fatal_status']
        assert transport['stop_transport']['full_diagnostic_register']=='r8'
        assert transport['stop_transport']['original_diagnostic_and_terminal_result_separate']
        views=fault.publisher_physical_views(s,physical['allocated_load_segments'],physical['resident_roots'])
        assert views==physical['native_fault_publish_containment'] and views['views']==physical['native_fault_publish_views']
        assert views['views']==[
            dict(name='capture',address=s['fault_top']-208,bytes=208,readonly=True),
            dict(name='record',address=s['fault_record'],bytes=256,readonly=False),
            dict(name='runtime',address=s['exec_fetch_context'],bytes=512,readonly=False)]
        assert views['capture_parent']['name']=='fault_stack' and views['capture_parent']['bytes']==16384
        assert views['resident_outputs_exclude_all_four_stacks'] and views['capture_excludes_other_three_stacks']
        assert views['readonly_borrow_not_hardware_readonly'] and views['temporary_prefix_lifetime_ends_before_fail_stop']
        whole=owner.linked_binding(layer,*paths,bootcall_objects=built['native']['bootcall_image_inventory'])
        assert whole['total_native_object_count']==97
        assert whole['explicit_image_native_object_count']==built['native']['linked_object_count']
        graph=whole['fault_publish_graph_native_text'];row=graph[owner.EXPORT]
        assert set(row['exports'])=={owner.EXPORT}
        assert row['complete_single_export_object_bound'] and len(row['abi_records'])==1 and not row['relocations']
        assert all(len(image['native'])==97 for image in whole['images'])
        stack=fault.prove(built['executable'],physical,expected_publication_kind=fault.PUBLICATION_KINDS[1])
        assert stack==built['fault_stack_proof']
        assert stack['schema']=='heptakernel.disk-init-fault-stack-proof.v2'
        assert stack['expected_publication_kind']==stack['actual_publication_kind']=='hia-fault-publish-v1'
        assert stack['fatal_path_kind']=='hia-stop-start-v1' and stack['original_stop_report_reachable']
        assert stack['initial_stack_bytes']==176 and stack['capture_stack_bytes']==208 and stack['temporary_control_bytes']==32
        p=stack['publisher_transitive_bound_bytes'];stop=stack['stop_start_transitive_bound_bytes']
        assert p>0 and stop>0 and stack['fatal_transitive_bound_bytes']==24+stop
        assert stack['component_bounds']==dict(captured_entry=208,publisher_call=216+p,restored_fail_stop=200+stop)
        assert stack['maximum_stack_bytes']==max(216+p,200+stop)
        assert stack['required_stack_bytes']==3*stack['maximum_stack_bytes']+4096<=16384
        assert p<=3880 and stop<=3896 and stack['native_regions']==97
        assert stack['publisher_whole_native_object']['object']['sha256']==part['caller']['object_sha256']
        assert stack['live_stack_intervals']['publisher_and_stop_are_sequential']
        assert stack['live_stack_intervals']['temporary_prefix_dead_before_stop']
        assert len(built['native_call_binding'])==len(runtime.CALLS)==26
        inputs={str(path.relative_to(ROOT)):owner.identity(path) for path in sorted(runtime.source_paths())}
        for name,receipt in inputs.items():
            target=out/'inputs'/name;target.parent.mkdir(parents=True,exist_ok=True)
            raw=(ROOT/name).read_bytes();assert owner.sha(raw)==receipt['sha256'];target.write_bytes(raw)
        owner.write_json(out/'whole-native-binding.json',whole)
        owner.write_json(out/'fault-stack-proof.json',stack)
        owner.write_json(out/'physical-binding.json',views)
        owner.write_json(out/'transport-binding.json',transport)
        controls=[]
        def changed(name,edit):
            value=copy.deepcopy(layer);edit(value)
            owner.write_json(out/(name+'.claim.json'),value)
            reject(name,lambda:owner.verify_build(value),controls)
        changed('native-total',lambda x:x.__setitem__('linked_object_count',96))
        changed('predecessor-count',lambda x:x.__setitem__('base_native_object_count',95))
        changed('added-object-count',lambda x:x.__setitem__('new_native_object_count',2))
        changed('missing-publisher-path',lambda x:x['object_paths'].pop())
        changed('reordered-prefix',lambda x:x['object_paths'].__setitem__(slice(0,2),x['object_paths'][1::-1]))
        changed('wrong-publisher-object-hash',lambda x:x['object_sha256'].__setitem__(-1,'0'*64))
        changed('invented-second-abi-record',lambda x:x['fault_publish']['graph']['prelink'].__setitem__('records',2))
        changed('wrong-publisher-export',lambda x:x['exports'].__setitem__('fault_publish','native_disk_init_stop_start'))
        changed('omitted-publisher-source',lambda x:x['source_inputs'].pop(str(owner.SOURCE)))
        changed('new-object-is-old-provider',lambda x:x['new_object_paths'].__setitem__(0,x['object_paths'][0]))
        changed('unearned-runtime-credit',lambda x:x.__setitem__('fault_publish_runtime_qualified',True))
        changed('relaxed-native-gate',lambda x:x['fault_publish']['graph']['prelink'].__setitem__('object_capacity',32))
        changed('wrong-source-custody',lambda x:x['fault_publish']['binding']['source'].__setitem__('sha256','0'*64))
        changed('changed-provider-claim',lambda x:x.__setitem__('fault_publish_old_provider_objects_changed',1))
        changed('invented-bootcall-claim',lambda x:x.__setitem__('fault_publish_bootcall_objects_added',1))
        changed('diagnostic-is-success-status',lambda x:x.__setitem__('fault_publish_result_is_success_status',True))
        changed('truncated-diagnostic-claim',lambda x:x.__setitem__('fault_publish_result_is_full_u64_diagnostic',False))
        changed('unbound-predecessor-receipt',lambda x:x['preserved_nonblock_runtime_report'].__setitem__('sha256','0'*64))
        assert len(controls)==18
        for name in ('fault_top','fault_stack','fault_record','runtime_state','exec_fetch_context',
                     'exec_fetch_context_end','boot_top','boot_stack','syscall_top','irq_top'):
            symbols=dict(s);symbols[name]+=16
            reject('physical-'+name,lambda:fault.publisher_physical_views(symbols,
                physical['allocated_load_segments'],physical['resident_roots']),controls)
        def missing_capture_parent(roots,loads):
            roots[:]=[row for row in roots if row['name']!='fault_stack']
        def missing_record(roots,loads):
            roots[:]=[row for row in roots if row['name']!='fault_record']
        def runtime_width(roots,loads):
            next(row for row in roots if row['name']=='exec_fetch_context')['bytes']-=8
        def executable_root(roots,loads):
            next(row for row in loads if row['flags']==6)['flags']=7
        def invented_capture(roots,loads):
            roots.append(dict(name='fault_publish_capture',start=s['fault_top']-208,
                end=s['fault_top'],bytes=208,kind='mutable'))
        for name,edit in (('missing-capture-parent',missing_capture_parent),('missing-record-owner',missing_record),
                ('runtime-owner-width',runtime_width),('executable-writable-root',executable_root),
                ('invented-resident-capture',invented_capture)):
            roots=copy.deepcopy(physical['resident_roots']);loads=copy.deepcopy(physical['allocated_load_segments'])
            edit(roots,loads)
            reject(name,lambda:fault.publisher_physical_views(s,loads,roots),controls)
        assert len(controls)==33
        for name in ('fatal_trap','fault_publish_capture_site','fault_publish_arguments_site',
                     'fault_publish_call_site','fault_publish_call_return','fault_publish_release_return',
                     'fatal_status','native_disk_init_fault_publish','stop_start_arguments_site',
                     'stop_report_call_site','stop_report_call_return','native_disk_init_stop_start',
                     'fault_record','exec_fetch_context','stop_report_state'):
            symbols=dict(s);symbols[name]+=1
            reject('transport-claim-'+name,lambda:runtime.fault_publish_binding(*paths,symbols),controls)
        reject('legacy-publication-cannot-qualify-hia-entry',
            lambda:fault.prove(built['executable'],physical,expected_publication_kind=fault.PUBLICATION_KINDS[0]),controls)
        assert len(controls)==len({row['name'] for row in controls})==49
        runtime.verify_runtime(built)
        assert owner.identity(args.runtime_report.resolve())==report['runtime_report']
        assert all(owner.identity(ROOT/name)==row for name,row in inputs.items())
        assert all(owner.identity(row['path'])==row for row in built['tools'].values())
        assert all(owner.identity(built['executable'][key]['path'])==built['executable'][key] for key in ('linked','image'))
        artifacts={str(path.relative_to(out)):owner.identity(path)
            for path in sorted(out.rglob('*')) if path.is_file()}
        owner.write_json(out/'artifacts.json',artifacts)
        assert all(owner.identity(out/name)==row for name,row in artifacts.items())
        report.update(status='PASS',rejection_controls=49,controls=controls,
            linked_native_objects=97,preserved_original_native_objects=96,new_objects=1,new_abi_records=1,
            ordinary_closed_graph_objects=1,new_bootcall_objects=0,original_provider_objects_changed=0,
            complete_source_object_and_loaded_text_bound=True,root_bytes=[208,256,512],
            full_u64_diagnostic_forwarded_without_status_guard=True,temporary_capture_released_bytes=32,
            all_original_sources_tools_and_images_reread=True,physical_binding=views,transport_binding=transport,
            fault_stack_proof_recomputed=True,fault_stack_bytes=16384,initial_fault_frame_bytes=176,
            before_publisher_call_bytes=208,publisher_native_bound=p,stop_start_native_bound=stop,
            maximum_fault_stack_bytes=stack['maximum_stack_bytes'],required_fault_stack_bytes=stack['required_stack_bytes'],
            independent_paths_combined_by_maximum=True,static_native_call_sites=26,
            preserved_fault_guest_campaigns_unmodified_except_top_level_object_count=True,
            new_fault_guest_campaigns=0,artifact_manifest=owner.identity(out/'artifacts.json'))
    except BaseException as error:report['error']=repr(error);raise
    finally:owner.write_json(out/'report.json',report)
    print(json.dumps({key:report[key] for key in ('status','rejection_controls','linked_native_objects',
        'root_bytes','required_fault_stack_bytes','native_executions','qemu_boots','runtime_qualified')}))

if __name__=='__main__':main()
