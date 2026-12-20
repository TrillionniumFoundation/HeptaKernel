#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Authenticate the import27 result and three current callback-dispatch campaigns."""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Callback dispatch qualification requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import build_disk_init_runtime as runtime
import disk_init_callback_dispatch_build_support as component
import disk_init_callback_dispatch_runtime_build_support as dispatcher
import disk_init_boot_progress_runtime_build_support as progress
import disk_init_callback_dispatch_transport_binding as transport_binding
import test_disk_init_callback_dispatch as component_test
import test_disk_init_callback_dispatch_transport as transport_test
from qualify_disk_init_descriptor_start import identity,authenticated,check_count_inventory


def verified_receipt(receipt):
    assert identity(receipt['path'])==receipt
    return receipt


def source_inputs(report,directory,built,commit):
    for relative,receipt in report['source_inputs'].items():
        assert not Path(relative).is_absolute() and '..' not in Path(relative).parts
        assert identity(ROOT/relative)==receipt
        raw=(Path(directory)/'inputs'/relative).read_bytes()
        assert len(raw)==receipt['bytes'] and hashlib.sha256(raw).hexdigest()==receipt['sha256']
        assert subprocess.check_output(['git','show',commit+':'+relative])==raw
        if relative in built['source_inputs']:
            assert built['source_inputs'][relative]==receipt


def component_readback(report,part):
    assert report['schema']=='heptakernel.disk-init-callback-dispatch-host.v1'
    assert report['native_report']==part['receipt']
    for key,count in (('ordinary_buffer_calls',885),('protected_dispatch_calls',232),
                      ('compiled_control_calls',8),('total_native_dispatch_calls',1125)):
        assert report[key]==count,key
    assert report['guest_executions']==report['privileged_operations']==0
    assert report['runtime_qualified'] is False and report['host_physical_authority_claimed'] is False
    replay=component_test.verify_saved(verified_receipt(report['trace'])['path'])
    assert replay==report['independent_trace_readback'] and replay['cases']==885
    protected=authenticated(report['protected_calls'])
    assert protected['status']=='PASS' and protected['protected_native_calls']==232
    assert len(protected['inaccessible_cases'])==228 and len(protected['guarded_cases'])==4
    assert protected['readonly_frame_calls']==4
    original=controlled=admitted=0
    for row in protected['inaccessible_cases']:
        low=row['bridge_status']&0xffffffff
        wanted=16 if low==16 else row['bridge_status'] if low else component_test.MASK-(70 if row['kind']=='controlled' else 21)
        assert row['actual']==wanted
        if row['kind']=='original':
            assert row['observations'] is None
            original+=int(low==0)
        else:
            assert row['kind']=='controlled'
            observed=[0]*9 if low else [1,row['pointers'][0],row['lengths'][0],
                row['pointers'][1],row['lengths'][1],component_test.MASK,16,0xabcdef0123456789,0]
            assert row['observations']==observed
            controlled+=int(low==0)
    for row in protected['guarded_cases']:
        before=[bytes.fromhex(root['before_hex'])[root['offset']:root['offset']+size]
                for root,size in zip(row['roots'],component_test.SIZES,strict=True)]
        wanted,expected,_=component_test.prediction(before,component_test.SIZES,row['frame_address'],row['bridge_status'])
        assert row['actual']==wanted
        for root,raw in zip(row['roots'],expected,strict=True):
            full=bytearray(bytes.fromhex(root['before_hex']))
            full[root['offset']:root['offset']+len(raw)]=raw
            assert full==bytes.fromhex(root['after_hex'])
        original+=1;admitted+=1
    assert report['original_provider_calls']==replay['original_provider_calls']+original
    assert report['original_provider_admitted_calls']==replay['original_provider_admitted_calls']+admitted
    assert report['controlled_provider_calls']==replay['controlled_provider_calls']+controlled
    assert len(report['compiled_controls'])==8 and all(row['detected'] for row in report['compiled_controls'])
    for row in report['compiled_controls']:
        verified_receipt(row['library'])
        path=Path(row['native']['path']);raw=path.read_bytes()
        assert component.sha(raw)==row['native']['object_sha256']
        assert component.sha(path.with_suffix('.hepta').read_bytes())==row['native']['source_sha256']
        assert row['native']['empty_PATH_identical_compiles']==2
    for key in ('controlled_library','seed','attempts'):
        verified_receipt(report[key])
    for receipt in report['tools'].values():verified_receipt(receipt)
    for command in report['commands']:
        assert command['returncode']==0
        verified_receipt(command['stdout']);verified_receipt(command['stderr'])
    for key in ('bridge_classification_uses_low32','nonterminal_diagnostics_preserve_full_u64',
                'exact_provider_action_collision_refused','terminal_and_bridge_error_bypass_all_root_access',
                'normal_shape_admission_owned_by_original_provider','readonly_frame_and_guard_pages_enforced',
                'original_provider_body_and_specification_unchanged','provider_effects_preserved_without_rollback',
                'controlled_calls_not_credited_as_originals','all_sources_tools_native_inputs_and_loaded_text_reread'):
        assert report[key] is True,key
    return dict(native_calls_replayed=1117,compiled_controls_authenticated=8,native_executions_added=0,
                original_provider_calls=report['original_provider_calls'],
                controlled_provider_calls=report['controlled_provider_calls'])


def transport_readback(report,part,built):
    assert report['schema']=='heptakernel.disk-init-callback-dispatch-transport.v1'
    assert report['native_report']==part['receipt']
    assert report['native_entries']==672 and report['original_calls']==352 and report['controlled_calls']==320
    assert report['original_provider_calls']==96 and report['controlled_provider_calls']==64
    assert report['guest_executions']==report['privileged_calls']==report['frame_bridge_calls']==0
    assert report['runtime_qualified'] is False
    rows=authenticated(report['trace']);assert len(rows)==672
    counts=transport_test.replay(rows)
    assert all(report[key]==value for key,value in counts.items())
    assert report['complete_payload_bytes_compared']==672*672
    assert report['complete_guard_bytes_compared']==672*128
    for key in ('normal_provider_effects_compared','full_bridge_word_and_full_terminal_comparison_qualified',
                'provider_action_collision_refused','controlled_calls_not_credited_as_original_provider',
                'callback_suffix_copied_verbatim','captured_frame_return_restored'):
        assert report[key] is True,key
    for key in ('source','observer','original_library','controlled_library','controlled_provider'):
        verified_receipt(report[key])
    assert Path(report['source']['path']).read_bytes()==transport_test.fixture_source()
    native=part['report'];rows={component.EXPORT:native['caller'],component.PROVIDER:native['providers'][component.PROVIDER]}
    original=component.text_bindings(rows,report['original_library']['path'])
    controlled=component.text_bindings({component.EXPORT:native['caller']},report['controlled_library']['path'],original_provider=False)
    assert original==report['original_native_binding'] and controlled==report['controlled_caller_binding']
    for key,field in (('original_library','production_transport_binding'),('controlled_library','controlled_transport_binding')):
        path=Path(report[key]['path']);parsed=runtime.elf(path.read_bytes())
        symbols={name:row['value'] for name,row in parsed['symbols'].items()}
        assert transport_binding.bind(path,path,symbols)==report[field]
        for name in ('kind','root_bytes','machine_argument_words','bridge_status_bits','bridge_classification_bits',
                     'terminal_action_bits','terminal_action','success_status',
                     'full_width_terminal_action_comparison','complete_bridge_result_in_sixth_argument'):
            assert report[field][name]==built['native_callback_finish_binding'][name],name
    return dict(native_calls_replayed=672,native_executions_added=0,counts=counts,
                complete_transport_images_reread=True,controlled_provider_not_credited_as_original=True)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('runtime-report','prior-qualification','component-report','transport-report','binding-report','output'):
        parser.add_argument('--'+name,type=Path,required=True)
    parser.add_argument('--source-commit',required=True)
    args=parser.parse_args()
    assert Path.cwd().resolve()==ROOT and re.fullmatch('[0-9a-f]{40}',args.source_commit)
    commit=subprocess.check_output(['git','rev-parse','HEAD'],text=True).strip()
    assert commit==args.source_commit
    subprocess.run(['git','diff','--exit-code'],check=True)
    subprocess.run(['git','diff','--cached','--exit-code'],check=True)
    runtime_id=identity(args.runtime_report);built=runtime.verify_runtime(args.runtime_report)
    current=built['native'];progress_layer=runtime.native.read_preserved_runtime(current)
    assert current['schema']==runtime.native.SCHEMA and current['linked_object_count']==100
    assert progress_layer['schema']==progress.SCHEMA and progress_layer['linked_object_count']==99
    assert current['object_paths'][:99]==progress_layer['object_paths']
    assert current['object_sha256'][:99]==progress_layer['object_sha256']
    native=progress.read_preserved_runtime(progress_layer)
    assert native['schema']==dispatcher.SCHEMA
    assert current['object_paths'][:98]==native['object_paths']
    assert current['object_sha256'][:98]==native['object_sha256']
    previous=dispatcher.read_preserved_runtime(native)
    assert native['linked_object_count']==98 and previous['linked_object_count']==97
    assert native['object_paths'][:97]==previous['object_paths'] and native['object_sha256'][:97]==previous['object_sha256']
    prior_id=identity(args.prior_qualification);prior=authenticated(prior_id)
    assert prior['schema']=='heptakernel.disk-init-import-prepare-runtime-ci.v1' and prior['status']=='PASS'
    assert prior['source_commit']==commit and prior['runtime']==runtime_id
    assert prior['campaign_count']==len(prior['reports'])==27 and prior['actual_guest_boots']==42
    assert prior['native_objects']==100 and prior['assembly_call_sites']==34
    assert prior['import_prepare_runtime_qualified'] is True
    for key in ('workflow','checker','entrypoint'):verified_receipt(prior[key])
    assert prior['checker']==identity(ROOT/'tools/qualify_disk_init_descriptor_start.py')
    assert prior['entrypoint']==identity(ROOT/'tools/qualify_disk_init_import_prepare.py')
    for row in prior['reports'].values():assert authenticated(row['receipt'])==row['report']
    counts_receipts={}
    for key,scope,prefix in (('descriptor_expected_counts','descriptor-start','descriptor-'),
                             ('device_expected_counts','device-prepare','device-'),
                             ('expected_counts','import-prepare','')):
        receipt=prior[key];path=(ROOT/'compatibility'/('disk-init-'+scope+'-ci-counts.json')).resolve()
        assert Path(receipt['path']).resolve()==path
        counts=authenticated(receipt)
        assert subprocess.check_output(['git','show',commit+':'+str(path.relative_to(ROOT))])==path.read_bytes()
        check_count_inventory(counts,{name:prior['reports'][prefix+name]
                                     for name in ('host','transport','binding')},scope=scope)
        counts_receipts[key]=receipt
    assert prior['full_linux_acceptance']=='HOLD' and prior['full_hia_rewrite_complete'] is False
    part=dict(receipt=native['callback_dispatch_report'],report=authenticated(native['callback_dispatch_report']))
    assert part['report']==native['callback_dispatch']
    component.verify(part['report'])
    assert part['report']['original_provider_report']==previous['callback_finish_report']
    reports={}
    for name,path in (('component',args.component_report),('transport',args.transport_report),('binding',args.binding_report)):
        receipt=identity(path);value=authenticated(receipt)
        assert value['status']=='PASS' and value['full_linux_acceptance']=='HOLD'
        assert value['native_report']==part['receipt']
        source_inputs(value,path.resolve().parent,built,commit) if name!='binding' else None
        reports['dispatch-'+name]=dict(receipt=receipt,report=value)
    host=component_readback(reports['dispatch-component']['report'],part)
    transport=transport_readback(reports['dispatch-transport']['report'],part,built)
    binding=reports['dispatch-binding']['report']
    assert binding['runtime_report']==runtime_id and binding['native_object_count']==98
    assert binding['current_runtime_native_object_count']==100 and binding['preserved_predecessor_objects']==97
    assert binding['assembly_call_sites']==34 and binding['rejected_controls']==len(binding['controls'])==84
    assert len({row['name'] for row in binding['controls']})==84
    assert all(row['status']=='REJECT' for row in binding['controls'])
    assert binding['native_executions']==binding['guest_executions']==binding['changed_image_executions']==0
    assert binding['transport']==built['native_callback_finish_binding']
    assert binding['physical']==built['physical_binding']['native_callback_finish_containment']
    assert binding['source_inputs']==built['source_inputs']
    for key in ('original_finish_provider_shared_without_recompilation','all_predecessor_objects_unchanged',
                'complete_two_object_text_and_metadata_bound'):assert binding[key] is True
    for name in ('syscall_exit','callback_finish'):
        proof=built[name+'_stack_proof']
        assert proof==prior['stacks'][name] and proof['status']=='PASS'
        assert proof['required_stack_bytes']==3*proof['maximum_stack_bytes']+4096<=262144
        assert proof['configured_stack_bytes']==262144
    assert built['callback_finish_stack_proof']['callback_dispatch_transport_bound'] is True
    assert built['syscall_exit_stack_proof']['actual_dispatch_kind']==transport_binding.KIND
    assert built['native_callback_finish_binding']['full_width_terminal_action_comparison'] is True
    assert built['native_call_binding']['callback_dispatch']['target_symbol']==component.EXPORT
    for row in reports.values():assert authenticated(row['receipt'])==row['report']
    verified_receipt(runtime_id);verified_receipt(prior_id)
    for receipt in counts_receipts.values():verified_receipt(receipt)
    source_inputs(built,built['output'],built,commit)
    for path in (Path(__file__).resolve(),Path(component_test.__file__),Path(transport_test.__file__)):
        assert subprocess.check_output(['git','show',commit+':'+str(path.relative_to(ROOT))])==path.read_bytes()
    assert subprocess.check_output(['git','rev-parse','HEAD'],text=True).strip()==commit
    subprocess.run(['git','diff','--exit-code'],check=True)
    subprocess.run(['git','diff','--cached','--exit-code'],check=True)
    result=dict(schema='heptakernel.disk-init-callback-dispatch-runtime-ci.v1',status='PASS',source_commit=commit,
        runtime=runtime_id,prior_qualification=prior_id,prior_campaign_count=27,added_campaign_count=3,campaign_count=30,
        checker=identity(__file__),native_objects=100,preserved_predecessor_objects=97,assembly_call_sites=34,
        callback_dispatch_native_object_count=98,boot_progress_runtime_qualified=False,
        boot_observe_runtime_qualified=False,
        **counts_receipts,
        callback_dispatch_component=part['receipt'],reports={**prior['reports'],**reports},
        component_readback=host,transport_readback=transport,callback_dispatch_binding=binding['transport'],
        callback_dispatch_physical=binding['physical'],stacks=prior['stacks'],actual_guest_boots=42,
        additional_guest_executions=0,readback_native_executions=0,callback_dispatch_runtime_qualified=True,
        import_prepare_runtime_qualified=True,complete_runtime_matrix_qualified=False,
        full_hia_rewrite_complete=False,full_linux_acceptance='HOLD')
    assert len(result['reports'])==30
    args.output.mkdir(parents=True,exist_ok=False)
    path=args.output/'report.json';path.write_text(json.dumps(result,sort_keys=True,indent=2)+'\n')
    print(json.dumps(dict(status='PASS',source_commit=commit,native_objects=100,campaign_count=30,
                         actual_guest_boots=42,report=identity(path)),sort_keys=True))


if __name__=='__main__':main()
