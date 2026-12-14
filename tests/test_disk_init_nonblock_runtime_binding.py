#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Verify the paired NONBLOCK owner using immutable image bytes and changed claims.

These controls change receipts, symbol claims and physical-layout claims only.
They neither rewrite machine code nor execute a privileged native provider.
"""
from __future__ import annotations
import argparse,copy,json,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('NONBLOCK runtime binding requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import build_disk_init_runtime as runtime
import disk_init_nonblock_runtime_build_support as owner

def nonblock_layer(current):
    if current['schema']==owner.SCHEMA:return current
    receipt=current['preserved_nonblock_runtime_report'];raw=Path(receipt['path']).read_bytes()
    assert len(raw)==receipt['bytes'] and owner.sha(raw)==receipt['sha256']
    result=json.loads(raw);assert result['schema']==owner.SCHEMA
    return result

def reject(name,action,controls):
    try:action()
    except (AssertionError,KeyError,ValueError) as error:
        controls.append(dict(name=name,status='REJECT',exception=type(error).__name__))
    else:raise AssertionError(('changed claim accepted',name))

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--runtime-report',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args();out=args.output.resolve();out.mkdir(parents=True,exist_ok=False)
    report=dict(schema='heptakernel.disk-init-nonblock-runtime-binding-test.v1',status='FAIL',
        output=str(out),runtime_report=owner.identity(args.runtime_report.resolve()),
        native_executions=0,provider_executions=0,qemu_boots=0,guest_executions=0,
        changed_image_executions=0,machine_code_mutation_controls=0,illegal_memory_probes=0,
        runtime_qualified=False,full_linux_acceptance='HOLD')
    try:
        built=json.loads(args.runtime_report.read_bytes());runtime.verify_runtime(built)
        layer=nonblock_layer(built['native']);owner.verify_build(layer)
        old=owner.read_preserved_runtime(layer)
        assert old['linked_object_count']==95 and layer['linked_object_count']==96
        assert layer['object_paths']==old['object_paths']+[layer['nonblock']['caller']['path']]
        assert layer['object_sha256']==old['object_sha256']+[layer['nonblock']['caller']['object_sha256']]
        assert layer['ordinary_graph_sizes']==old['ordinary_graph_sizes']+[1]
        assert layer['bootcall_image_inventory']['bootcall_objects']==old['bootcall_image_inventory']['bootcall_objects']
        assert len(layer['bootcall_image_inventory']['bootcall_objects'])==3
        part=layer['nonblock'];owner.component.verify(part)
        gate=part['graph']['prelink']
        assert (gate['objects'],gate['records'],gate['relocations'],gate['object_capacity'])==(1,2,0,24)
        assert part['caller']['empty_PATH_identical_compiles']==2
        assert part['binding']['source']['sha256']==owner.component.SOURCE_SHA256
        assert part['binding']['contract']['provider_sources']==owner.component.PROVIDER_SOURCES
        physical=built['physical_binding'];s=physical['symbols']
        paths=[Path(built['executable'][name]['path']) for name in ('linked','image')]
        transport=runtime.nonblock_binding(*paths,s)
        assert transport==built['native_nonblock_binding']
        assert transport['root_bytes']==[160,122880]
        assert (transport['begin_argument_words'],transport['end_argument_words'])==(4,5)
        assert transport['bridge_status_argument_bits']==32 and transport['end_result_bits']==64
        assert transport['status_selection_after_end'] and transport['all_original_frame_returns_pass_through_end']
        assert transport['initial_sidecar_bytes_zero'] and transport['sidecar_offset']==119040
        views=runtime.nonblock_physical_views(s,physical['allocated_load_segments'],physical['resident_roots'])
        assert views==physical['native_nonblock_containment'] and views['views']==physical['native_nonblock_views']
        assert views['views'][0]['address']==s['syscall_top']-160 and views['callback_rsp']==s['syscall_top']-224
        assert views['raw_is_inside_owned_capture_prefix'] and views['context_excludes_all_four_active_stacks']
        assert views['sidecar']['address']==s['system_context']+119040
        proof=owner.linked_binding(layer,*paths,bootcall_objects=built['native']['bootcall_image_inventory'])
        assert proof['total_native_object_count']==96
        assert proof['explicit_image_native_object_count']==built['native']['linked_object_count']
        graph=proof['nonblock_graph_native_text'];row=graph[owner.EXPORT]
        assert set(row['exports'])==set(owner.NONBLOCK_EXPORTS)
        assert row['both_exports_bound_to_same_whole_object'] and len(row['abi_records'])==2 and not row['relocations']
        assert all(len(image['native'])==96 for image in proof['images'])
        stack=runtime.syscall_exit_stack.prove(built['executable'],physical)
        assert stack==built['syscall_exit_stack_proof']
        assert stack['schema']=='heptakernel.disk-init-syscall-exit-stack-proof.v3'
        assert stack['actual_nonblock_kind']=='hia-nonblock-bracket-v1'
        assert stack['initial_stack_bytes']==224 and stack['configured_stack_bytes']==262144
        assert stack['sequential_native_call_peaks_combined_by_maximum']
        for entry in ('begin','end'):
            bound=stack['nonblock_'+entry+'_transitive_bound_bytes']
            assert bound>0 and stack['component_bounds']['nonblock_'+entry]==224+8+bound
        assert stack['maximum_stack_bytes']==max(stack['component_bounds'].values())
        assert stack['required_stack_bytes']==3*stack['maximum_stack_bytes']+4096<=262144
        assert stack['nonblock_whole_native_object']['object']['sha256']==part['caller']['object_sha256']
        assert len(built['native_call_binding'])==len(runtime.CALLS)==26
        inputs={str(path.relative_to(ROOT)):owner.identity(path) for path in sorted(runtime.source_paths())}
        for name,receipt in inputs.items():
            target=out/'inputs'/name;target.parent.mkdir(parents=True,exist_ok=True)
            raw=(ROOT/name).read_bytes();assert owner.sha(raw)==receipt['sha256'];target.write_bytes(raw)
        owner.write_json(out/'whole-native-binding.json',proof)
        owner.write_json(out/'syscall-stack-proof.json',stack)
        owner.write_json(out/'physical-binding.json',views)
        owner.write_json(out/'transport-binding.json',transport)
        controls=[]
        def changed(name,edit):
            value=copy.deepcopy(layer);edit(value)
            owner.write_json(out/(name+'.claim.json'),value)
            reject(name,lambda:owner.verify_build(value),controls)
        changed('native-total',lambda x:x.__setitem__('linked_object_count',95))
        changed('predecessor-count',lambda x:x.__setitem__('base_native_object_count',94))
        changed('added-object-count',lambda x:x.__setitem__('new_native_object_count',2))
        changed('missing-owner-path',lambda x:x['object_paths'].pop())
        changed('reordered-prefix',lambda x:x['object_paths'].__setitem__(slice(0,2),x['object_paths'][1::-1]))
        changed('wrong-owner-object-hash',lambda x:x['object_sha256'].__setitem__(-1,'0'*64))
        changed('omitted-second-abi-record',lambda x:x['nonblock']['graph']['prelink'].__setitem__('records',1))
        changed('wrong-end-export',lambda x:x['exports'].__setitem__('nonblock_end','native_disk_init_nonblock_begin'))
        changed('omitted-owner-source',lambda x:x['source_inputs'].pop(str(owner.SOURCE)))
        changed('new-object-is-old-provider',lambda x:x['new_object_paths'].__setitem__(0,x['object_paths'][0]))
        changed('separate-object-claim',lambda x:x.__setitem__('nonblock_two_entries_same_object',False))
        changed('unearned-runtime-credit',lambda x:x.__setitem__('nonblock_runtime_qualified',True))
        changed('relaxed-native-gate',lambda x:x['nonblock']['graph']['prelink'].__setitem__('object_capacity',32))
        changed('wrong-source-custody',lambda x:x['nonblock']['binding']['source'].__setitem__('sha256','0'*64))
        changed('changed-provider-claim',lambda x:x.__setitem__('nonblock_old_provider_objects_changed',1))
        changed('invented-bootcall-claim',lambda x:x.__setitem__('nonblock_bootcall_objects_added',1))
        assert len(controls)==16
        for name in ('system_context','system_context_end','state','saved','adapter_request','process_state',
                     'captured_frame','syscall_top','syscall_stack','boot_top','fault_top','irq_top'):
            symbols=dict(s);symbols[name]+=16
            reject('physical-'+name,lambda:runtime.nonblock_physical_views(symbols,
                physical['allocated_load_segments'],physical['resident_roots']),controls)
        def missing_context(roots,loads):
            roots[:]=[row for row in roots if row['name']!='system_context']
        def missing_stack(roots,loads):
            roots[:]=[row for row in roots if row['name']!='syscall_stack']
        def context_width(roots,loads):
            next(row for row in roots if row['name']=='system_context')['bytes']-=8
        def executable_root(roots,loads):
            next(row for row in loads if row['flags']==6)['flags']=7
        def invented_sidecar(roots,loads):
            roots.append(dict(name='nonblock_sidecar',start=s['system_context']+119040,
                end=s['system_context']+119200,bytes=160,kind='mutable'))
        for name,edit in (('missing-context-owner',missing_context),('missing-stack-owner',missing_stack),
                ('context-owner-width',context_width),('executable-writable-root',executable_root),
                ('invented-resident-sidecar',invented_sidecar)):
            roots=copy.deepcopy(physical['resident_roots']);loads=copy.deepcopy(physical['allocated_load_segments'])
            edit(roots,loads)
            reject(name,lambda:runtime.nonblock_physical_views(s,loads,roots),controls)
        for name in ('nonblock_begin_arguments_site','nonblock_begin_call_site','nonblock_begin_call_return',
                     'nonblock_begin_guard_return','nonblock_end_arguments_site','nonblock_end_call_site',
                     'nonblock_end_call_return'):
            symbols=dict(s);symbols[name]+=1
            reject('transport-claim-'+name,lambda:runtime.nonblock_binding(*paths,symbols),controls)
        assert len(controls)==len({row['name'] for row in controls})==40
        runtime.verify_runtime(built)
        assert owner.identity(args.runtime_report.resolve())==report['runtime_report']
        assert all(owner.identity(ROOT/name)==row for name,row in inputs.items())
        assert all(owner.identity(row['path'])==row for row in built['tools'].values())
        assert all(owner.identity(built['executable'][key]['path'])==built['executable'][key] for key in ('linked','image'))
        artifacts={str(path.relative_to(out)):owner.identity(path) for path in sorted(out.iterdir()) if path.is_file()}
        owner.write_json(out/'artifacts.json',artifacts)
        assert all(owner.identity(out/name)==row for name,row in artifacts.items())
        report.update(status='PASS',rejection_controls=40,controls=controls,
            linked_native_objects=96,preserved_original_native_objects=95,new_objects=1,new_abi_records=2,
            ordinary_closed_graph_objects=1,new_bootcall_objects=0,original_provider_objects_changed=0,
            complete_source_object_and_loaded_text_bound=True,root_bytes=[160,122880],
            full_u32_bridge_status_forwarded=True,full_u64_end_result_guarded=True,
            all_original_sources_tools_and_images_reread=True,physical_binding=views,transport_binding=transport,
            syscall_exit_stack_proof_recomputed=True,syscall_stack_bytes=262144,initial_callback_debt=224,
            nonblock_begin_bound=stack['nonblock_begin_transitive_bound_bytes'],
            nonblock_end_bound=stack['nonblock_end_transitive_bound_bytes'],
            maximum_syscall_stack_bytes=stack['maximum_stack_bytes'],required_syscall_stack_bytes=stack['required_stack_bytes'],
            preserved_process_guest_campaign='tests/test_disk_init_process.py',
            separate_nonblock_guest_campaign='tests/test_disk_init_nonblock_runtime.py',
            artifact_manifest=owner.identity(out/'artifacts.json'))
    except BaseException as error:report['error']=repr(error);raise
    finally:owner.write_json(out/'report.json',report)
    print(json.dumps({key:report[key] for key in ('status','rejection_controls','linked_native_objects',
        'root_bytes','required_syscall_stack_bytes','native_executions','qemu_boots','runtime_qualified')}))

if __name__=='__main__':main()
