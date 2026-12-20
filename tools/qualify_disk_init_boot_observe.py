#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Authenticate 32 retained campaigns and three production boot-observe campaigns."""
from __future__ import annotations
import argparse
from collections import Counter
import gzip
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
if sys.flags.optimize or not __debug__:
    raise SystemExit('Boot-observe qualification requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import build_disk_init_runtime as runtime
import disk_init_boot_observe_runtime_build_support as owner
import disk_init_boot_observe_build_support as component
import test_disk_init_boot_observe as host_test
import test_disk_init_boot_observe_transport as transport_test
import test_disk_init_boot_observe_runtime_binding as binding_test
from qualify_disk_init_callback_dispatch import source_inputs,verified_receipt
from qualify_disk_init_descriptor_start import identity,authenticated,check_count_inventory

IMPORTED_COMMIT='0b1c068aaee0a6c56970568b5061263e996d3603'
IMPORTED_BLOBS={
    'src/disk_init_boot_observe.hepta':'8482eec6e19ca9fd5f9ec1f984068867ddac6f6f',
    'compatibility/disk-init-boot-observe-abi.json':'c3b5c3bad16eecc027cfca4935300d4252b560e9',
    'docs/native-disk-init-boot-observe.md':'abf34b5618e85914947979064d3ff9ac8c43f014',
    'tests/disk_init_boot_observe_build_support.py':'899de63ce1cf59de9a6175ef2807c864c4deb8bb',
    'tests/test_disk_init_boot_observe.py':'91d05f1536fec83c1a8eed343c2547e130a46eda',
}


def imported_source_identity(commit):
    rows={}
    for name,expected in IMPORTED_BLOBS.items():
        path=ROOT/name;raw=path.read_bytes()
        blob=hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()
        assert blob==expected and subprocess.check_output(['git','show',commit+':'+name])==raw
        rows[name]=dict(identity(path),git_blob=blob)
    return dict(original_commit=IMPORTED_COMMIT,files=rows,original_bytes_unchanged=True)


def compiled_source_readback(compiled,library,binding,part,source):
    path=Path(compiled['path']).resolve();raw=host_test.inspect_caller(compiled)
    assert raw==path.read_bytes() and compiled['abi']==part['caller']['abi']
    assert compiled['compiler_sha256']==part['compilers']['disjoint']['sha256']
    assert compiled['empty_PATH_identical_compiles']==2
    assert path.with_suffix('.hepta').read_bytes()==source and component.sha(source)==compiled['source_sha256']
    for index in range(2):
        assert path.with_name(f'control.compile-{index}.stdout').read_bytes()==raw
        assert path.with_name(f'control.compile-{index}.stderr').read_bytes()==b''
    verified_receipt(library)
    assert component.text_bindings({component.EXPORT:compiled},library['path'])==binding
    assert component.elf(Path(library['path']).read_bytes())['sections']['.hia.abi']['data']==\
        component.elf(raw)['sections']['.hia.abi']['data']


def trace_observation(row):
    before=[bytes.fromhex(raw)[host_test.GUARD:-host_test.GUARD] for raw in row['before_guarded_hex']]
    after=[bytes.fromhex(raw)[host_test.GUARD:-host_test.GUARD] for raw in row['after_guarded_hex']]
    result,expected=host_test.prediction(before,row['lengths'],row['event'],row['value'])
    return dict(actual=row['actual'],expected_result=result,normal_return=True,
        difference_observed=(row['actual']!=result or after!=expected),guards_unchanged=True,
        actual_root_sha256=list(map(component.sha,after)),expected_root_sha256=list(map(component.sha,expected)))


def host_readback(report,part,part_receipt):
    assert report['schema']=='heptakernel.disk-init-boot-observe-host.v1' and report['status']=='PASS'
    assert report['native_report']==part_receipt
    assert (report['original_campaign_calls'],report['original_control_witness_calls'],
        report['unmodified_owner_calls'],report['compiled_normal_return_calls'],
        report['total_guarded_normal_returns'],report['total_native_normal_returns'],
        report['total_native_function_entries'])==(773,29,802,29,831,901,903)
    assert report['attempted_original_calls']==report['actual_original_calls']==802
    assert report['attempted_compiled_control_calls']==report['actual_compiled_control_calls']==29
    assert report['compiled_source_variants']==31 and report['repeated_same_allocation_calls']==28
    planned=host_test.planned_cases(bytes(32));changes=host_test.controls()
    refused=sum(not host_test.admitted(row['lengths'],row['event']) for row in planned+changes)
    assert len(planned)==773 and len(changes)==29 and refused==71
    assert report['unmodified_refusals']==refused and report['unmodified_admitted_event_returns']==802-refused
    assert report['guest_executions']==report['provider_calls']==report['actual_device_io_calls']==0
    assert report['privileged_host_executions']==report['terminal_executions']==report['machine_code_mutations']==0
    assert report['runtime_qualified'] is report['boot_stack_qualified'] is report['physical_provenance_qualified'] is False
    assert report['architectural_user_return'] is report['intermediate_publication_order_observed'] is False
    assert report['field_updates_are_atomic'] is report['host_payload_read_order_observed'] is False
    assert report['full_linux_acceptance']=='HOLD'
    directory=Path(report['output']).resolve()
    for key,name in (('trace','calls.jsonl.gz'),('attempts','attempts.jsonl'),('seed','seed.bin'),
                     ('case_inventory','case-inventory.json'),('artifact_manifest','artifacts.json')):
        assert Path(report[key]['path']).resolve()==directory/name;verified_receipt(report[key])
    replay=host_test.verify_saved(report['trace']['path'])
    assert replay==report['independent_trace_readback'] and replay['normal_return_calls']==831
    assert replay['native_calls_added']==0
    with gzip.open(report['trace']['path'],'rt',encoding='utf-8') as stream:rows=[json.loads(line) for line in stream]
    by_id={row['id']:row for row in rows};assert len(by_id)==len(rows)==831
    cases=[]
    for row in rows:
        if row['kind']=='compiled-control':continue
        before=bytes.fromhex(row['before_guarded_hex'][0])[64:-64]
        after=bytes.fromhex(row['after_guarded_hex'][0])[64:-64]
        cases.append(dict(id=row['id'],kind=row['kind'],category=row['category'],lengths=row['lengths'],
            event=row['event'],value=row['value'],result=row['actual'],admitted_event=host_test.admitted(row['lengths'],row['event']),
            normal_return=True,replay_of=row['replay_of'],complete_owned_payload_bytes_compared=len(after),guard_bytes_compared=128,
            before_count=host_test.word(before,0),after_count=host_test.word(after,0),
            before_status=host_test.word(before,8),after_status=host_test.word(after,8)))
    assert cases==report['cases'] and len(cases)==802
    assert report['original_campaign_categories']==replay['original_campaign_categories']
    assert report['logical_root_bytes_by_event']=={'0':16,'1':16,'2':512}
    assert report['preserved_root_bytes_by_event']=={'0':8,'1':8,'2':504}
    assert report['guard_bytes_per_call']==128
    source=component.SOURCE.read_bytes();assert len(report['compiled_controls'])==len(changes)==29
    for index,(row,change) in enumerate(zip(report['compiled_controls'],changes,strict=True)):
        assert row['name']==change['name'] and row['source_change']==change
        assert Path(row['native']['path']).resolve()==directory/f'control-{index}'/'control.o'
        compiled_source_readback(row['native'],row['linked']['library'],row['linked']['text_binding'],
                                part,host_test.changed_source(source,change))
        assert row['original_witness']==trace_observation(by_id['witness/'+change['name']])
        assert row['observation']==trace_observation(by_id['control/'+change['name']])
        assert row['original_witness']['difference_observed'] is False and row['observation']['difference_observed'] is True
    protected=report['protected_shapes']
    assert (protected['original_calls'],protected['high_word_length_refusals'],
            protected['unknown_event_refusals'],protected['compiled_fault_entries'])==(70,6,28,2)
    assert protected['full_declared_virtual_extents_reserved'] is protected['protection_catches_payload_reads_and_writes'] is True
    assert protected['ordinary_mutbuf_entries'] is False
    original=authenticated(protected['original_report'])
    assert original['status']=='PASS' and original['library']==part['shared_library']
    assert original['native_calls']==70 and original['guest_executions']==0
    assert original['exact_cases']==host_test.protected_shapes()
    assert original['deliberately_inaccessible_payloads'] is original['complete_declared_virtual_extents_reserved'] is True
    assert original['payload_reads_and_writes_excluded_by_protection'] is original['loaded_native_text_reread'] is True
    assert original['ordinary_mutbuf_entry'] is False
    verified_receipt(protected['original_attempts'])
    attempts=[json.loads(line) for line in Path(protected['original_attempts']['path']).read_text().splitlines()]
    assert len(attempts)==140 and len(original['calls'])==70
    for index,(case,row) in enumerate(zip(host_test.protected_shapes(),original['calls'],strict=True)):
        assert {key:row[key] for key in case}==case
        assert row['normal_return'] is True and row['actual']==host_test.MASK-21
        assert attempts[2*index]==dict(case,mappings=row['mappings'],stage='before_call')
        assert attempts[2*index+1]==dict(name=case['name'],stage='returned',actual=host_test.MASK-21)
        assert len(row['mappings'])==1;mapping=row['mappings'][0];length=case['lengths'][0]
        assert mapping['declared_length']==length and mapping['reserved_payload_bytes']>=max(16,length)
        page=(mapping['bytes']-mapping['reserved_payload_bytes'])//2
        assert page>=4096 and page&(page-1)==0
        assert mapping['bytes']==mapping['reserved_payload_bytes']+2*page and mapping['payload']==mapping['base']+page
    variants=[
        dict(name='early-read',function=component.EXPORT,old='  root_bytes:usize = buffer.len(view)',
             new='  early_at:usize = const() {"value":0}\n  early_byte:u8 = buffer.load(view,early_at)\n  root_bytes:usize = buffer.len(view)'),
        dict(name='truncate-length',function=component.EXPORT,old='  root_bytes:usize = buffer.len(view)',
             new='  full_bytes:usize = buffer.len(view)\n  low_bytes:u32 = int.cast(full_bytes) {"mode":"wrap"}\n  root_bytes:usize = int.cast(low_bytes) {"mode":"wrap"}')]
    expected_fault_commands=[]
    assert len(protected['compiled_protected_controls'])==2
    for receipt,change in zip(protected['compiled_protected_controls'],variants,strict=True):
        fault=authenticated(receipt)
        assert fault['schema']=='heptakernel.disk-init-boot-observe-protected-control.v1'
        assert fault['status']=='FAULT_OBSERVED' and fault['signal'] in (7,11)
        assert fault['native_calls']==1 and fault['normal_returns']==fault['machine_code_mutations']==0
        assert fault['privileged_operations'] is False and fault['source_change']==change
        compiled_source_readback(fault['compiled'],fault['library'],fault['text_binding'],
                                part,host_test.changed_source(source,change))
        verified_receipt(fault['attempts'])
        attempts=[json.loads(line) for line in Path(fault['attempts']['path']).read_text().splitlines()]
        assert len(attempts)==1;before=attempts[0]
        assert before['name']==change['name'] and before['stage']=='before_call' and before['value']==host_test.MASK
        expected_length,expected_event=(16,3) if change['name']=='early-read' else ((1<<32)+512,2)
        assert before['lengths']==[expected_length] and before['event']==expected_event
        assert len(before['mappings'])==1 and before['mappings'][0]['reserved_payload_bytes']>=expected_length
        assert not Path(fault['attempts']['path']).with_name('report.json').exists()
        argv=[report['tools']['python']['path'],'-I','-S','-B',str(ROOT/'tests/test_disk_init_boot_observe.py'),
            '--protected-shapes',fault['library']['path'],str(Path(fault['attempts']['path']).parent),
            '--fault-control',change['name']]
        expected_fault_commands.append((argv,-fault['signal']))
    actual_fault_commands=[]
    for command in report['commands']:
        verified_receipt(command['stdout']);verified_receipt(command['stderr'])
        if command['returncode']:actual_fault_commands.append((command['argv'],command['returncode']))
        else:assert command['stderr']['bytes']==0
    assert actual_fault_commands==expected_fault_commands
    for receipt in report['tools'].values():verified_receipt(receipt)
    artifacts=authenticated(report['artifact_manifest'])
    for name,receipt in artifacts.items():
        assert not Path(name).is_absolute() and '..' not in Path(name).parts
        assert Path(receipt['path']).resolve()==directory/name;verified_receipt(receipt)
    assert report['standalone_stack_receipt']==part['stack']
    assert report['protected_original_calls']==70 and report['compiled_protected_fault_entries']==2
    assert report['protected_high_word_length_refusals']==6 and report['protected_unknown_event_refusals']==28
    assert report['deliberate_memory_faults']==2 and report['instrumented_inaccessible_entries']==report['invalid_memory_probes']==72
    for key in ('full_declared_buffer_extents_allocated','full_u64_event_count_value_and_status_observed',
                'counter_wrap_observed','count_ignores_value_observed','complete_status_return_observed',
                'captured_rsp_is_opaque_data','host_observes_only_terminal_state','shape_gate_exact_source_bound',
                'all_sources_tools_objects_loaded_text_and_saved_roots_reread',
                'standalone_stack_is_not_boot_stack_proof','full_runtime_binding_and_boot_stack_qualification_pending'):
        assert report[key] is True,key
    return dict(guarded_native_returns_replayed=831,protected_original_refusals_replayed=70,
        compiled_semantic_controls_authenticated=29,compiled_protected_fault_entries_authenticated=2,
        original_component_entries=872,total_native_entries_authenticated=903,
        artifact_files_reread=len(artifacts),native_executions_added=0,standalone_runtime_qualified=False)


def binding_readback(report,built,part_receipt):
    assert report['schema']=='heptakernel.disk-init-boot-observe-runtime-binding.v2' and report['status']=='PASS'
    assert report['native_object_count']==report['current_native_object_count']==report['current_runtime_native_object_count']==100
    assert report['preserved_predecessor_objects']==99 and report['actual_all_native_call_sites']==34
    assert report['actual_boot_observe_call_sites']==5 and report['retained_descriptor_owner_calls']==1
    assert report['retained_descriptor_publication_boundaries']==2 and report['new_descriptor_observe_calls']==0
    assert report['all_seven_original_boot_boundaries_bound'] is True and report['legacy_seven_observer_call_runtime_claimed'] is False
    assert report['component_report']==part_receipt and report['source_inputs']==built['source_inputs']
    assert report['native_boot_observe_source']==built['native']['boot_observe']['binding']['source']
    assert report['transport']==built['native_boot_observe_binding']
    assert report['physical']==built['physical_binding']['native_boot_observe_containment']
    assert report['descriptor_compatibility']==built['native']['boot_observe_integration_binding']
    assert report['native_executions']==report['guest_executions']==report['changed_image_executions']==report['privileged_host_executions']==0
    assert report['runtime_qualified'] is False and report['full_linux_acceptance']=='HOLD'
    controls=report['controls']
    assert report['rejected_controls']==len(controls)==len({row['name'] for row in controls})==binding_test.EXPECTED_CONTROLS==322
    assert all(row['status']=='REJECT' and row['executed'] is False for row in controls)
    assert report['controls_by_stage']==dict(Counter(row['stage'] for row in controls))
    symbols=built['physical_binding']['symbols'];paths=[built['executable'][key]['path'] for key in ('linked','image')]
    assert binding_test.boundary_binding(*paths,symbols)==report['transport']
    expected=Counter(runtime.CALLS.values())
    assert Counter(row['target_symbol'] for row in built['native_call_binding'].values())==expected
    assert len(expected)==28 and sum(expected.values())==34 and expected[component.EXPORT]==5
    assert expected[owner.EXPORTS['boot_progress']]==3 and expected[owner.EXPORTS['descriptor_start']]==1
    texts=[owner.boot_observe_graph_text_binding(built['native'],runtime.elf(Path(path).read_bytes())) for path in paths]
    assert texts[0]==texts[1]==report['native_text']
    assert report['native_boot_observe_graph']==binding_test.native_observe_graph(built,symbols,texts[0],built['native']['boot_observe'])
    assert report['bootcall_aggregate']==built['executable']['executable_binding']['bootcall_aggregate']
    assert (report['bootcall_metadata_bytes'],report['bootcall_metadata_callers'],report['bootcall_metadata_records'],
            report['bootcall_external_call_sites'])==(2656,3,8,5)
    assert report['metadata_owner_object_indices']==[91,92,93] and report['ordinary_tail_object_index']==99
    for key in ('original99_objects_preserved','all_provider_arguments_reloaded','all_four_stack_proofs_retained',
                'copied_image_instruction_controls_bypass_image_receipt'):assert report[key] is True
    assert report['ordinary_graphs_added']==1 and report['ordinary_graph_object_capacity']==24
    proof=built['boot_stack_proof']
    assert proof['status']=='PASS' and proof['candidate_only'] is False and proof['native_regions']==100
    assert proof['minimum_capacity_multiple']==3 and proof['additional_reserve_bytes']==4096
    assert proof['configured_stack_bytes']==proof['evaluated_stack_bytes']==65536
    assert proof['required_stack_bytes']==3*proof['maximum_stack_bytes']+4096<=65536
    assert report['boot_stack']=={key:proof[key] for key in report['boot_stack']}
    return dict(rejected_controls_authenticated=322,observer_call_sites=5,
        retained_descriptor_owner_calls=1,retained_descriptor_publication_boundaries=2,new_descriptor_observe_calls=0,
        native_executions_added=0,all_seven_original_boot_boundaries_bound=True)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('runtime-report','prior-qualification','host-report','transport-report','binding-report','output'):
        parser.add_argument('--'+name,type=Path,required=True)
    parser.add_argument('--source-commit',required=True);args=parser.parse_args()
    assert Path.cwd().resolve()==ROOT and re.fullmatch('[0-9a-f]{40}',args.source_commit)
    commit=subprocess.check_output(['git','rev-parse','HEAD'],text=True).strip();assert commit==args.source_commit
    subprocess.run(['git','diff','--exit-code'],check=True);subprocess.run(['git','diff','--cached','--exit-code'],check=True)
    runtime_id=identity(args.runtime_report);built=runtime.verify_runtime(args.runtime_report);native=built['native']
    assert native['schema']==owner.SCHEMA and native['linked_object_count']==100
    previous=owner.read_preserved_runtime(native);assert previous['schema']==owner.base.SCHEMA and previous['linked_object_count']==99
    assert native['object_paths'][:99]==previous['object_paths'] and native['object_sha256'][:99]==previous['object_sha256']
    prior_id=identity(args.prior_qualification);prior=authenticated(prior_id)
    assert prior['schema']=='heptakernel.disk-init-boot-progress-runtime-ci.v2' and prior['status']=='PASS'
    assert prior['source_commit']==commit and prior['runtime']==runtime_id
    assert prior['campaign_count']==len(prior['reports'])==32 and prior['actual_guest_boots']==42
    assert prior['native_objects']==100 and prior['assembly_call_sites']==34
    assert prior['boot_progress_native_object_count']==99
    assert prior['boot_progress_runtime_qualified'] is prior['callback_dispatch_runtime_qualified'] is prior['import_prepare_runtime_qualified'] is True
    assert prior['boot_observe_runtime_qualified'] is False
    assert prior['full_linux_acceptance']=='HOLD' and prior['full_hia_rewrite_complete'] is False
    verified_receipt(prior['checker']);assert prior['checker']==identity(ROOT/'tools/qualify_disk_init_boot_progress.py')
    for row in prior['reports'].values():assert authenticated(row['receipt'])==row['report']
    counts_receipts={}
    for key,scope,prefix in (('descriptor_expected_counts','descriptor-start','descriptor-'),
                             ('device_expected_counts','device-prepare','device-'),('expected_counts','import-prepare','')):
        receipt=prior[key];path=(ROOT/'compatibility'/('disk-init-'+scope+'-ci-counts.json')).resolve()
        assert Path(receipt['path']).resolve()==path;counts=authenticated(receipt)
        assert subprocess.check_output(['git','show',commit+':'+str(path.relative_to(ROOT))])==path.read_bytes()
        check_count_inventory(counts,{name:prior['reports'][prefix+name] for name in ('host','transport','binding')},scope=scope)
        counts_receipts[key]=receipt
    part_receipt=native['boot_observe_report'];part=authenticated(part_receipt)
    assert part==native['boot_observe'];component.verify(part)
    reports={}
    for name,path in (('host',args.host_report),('transport',args.transport_report),('binding',args.binding_report)):
        receipt=identity(path);report=authenticated(receipt)
        assert report['status']=='PASS' and report['full_linux_acceptance']=='HOLD'
        reports['observe-'+name]=dict(receipt=receipt,report=report)
    host=reports['observe-host']['report'];assert Path(host['output']).resolve()==args.host_report.resolve().parent
    source_inputs(host,host['output'],built,commit)
    assert set(host['source_inputs'])=={str(path.relative_to(ROOT)) for path in host_test.source_paths()}
    host_proof=host_readback(host,part,part_receipt)
    transport=reports['observe-transport']['report']
    assert Path(transport['output']).resolve()==args.transport_report.resolve().parent
    assert transport['native_report']==part_receipt
    source_inputs(transport,transport['output'],built,commit)
    assert set(transport['source_inputs'])=={str(path.relative_to(ROOT)) for path in transport_test.source_paths()}
    transport_proof=transport_test.readback(transport)
    assert transport_proof['native_entries']==448 and transport_proof['harness_cases']==232
    binding=reports['observe-binding']['report'];assert binding['runtime_report']==runtime_id
    binding_proof=binding_readback(binding,built,part_receipt);custody=imported_source_identity(commit)
    for name in ('boot','fault','syscall_exit','callback_finish'):assert prior['stacks'][name]==built[name+'_stack_proof']
    source_inputs(built,built['output'],built,commit)
    for relative in ('tools/qualify_disk_init_boot_observe.py','tests/test_disk_init_boot_observe_runtime_binding.py',
                     'tests/test_disk_init_boot_observe_transport.py','tests/disk_init_boot_observe_transport_binding.py',
                     'compatibility/disk-init-boot-observe-runtime-abi.json','.github/workflows/native-disk-init-import-prepare.yml'):
        assert subprocess.check_output(['git','show',commit+':'+relative])==(ROOT/relative).read_bytes()
    verified_receipt(runtime_id);verified_receipt(prior_id)
    for receipt in counts_receipts.values():verified_receipt(receipt)
    for row in reports.values():assert authenticated(row['receipt'])==row['report']
    assert subprocess.check_output(['git','rev-parse','HEAD'],text=True).strip()==commit
    subprocess.run(['git','diff','--exit-code'],check=True);subprocess.run(['git','diff','--cached','--exit-code'],check=True)
    result=dict(schema='heptakernel.disk-init-boot-observe-runtime-ci.v2',status='PASS',source_commit=commit,
        runtime=runtime_id,prior_qualification=prior_id,prior_campaign_count=32,added_campaign_count=3,campaign_count=35,
        checker=identity(__file__),workflow=identity(ROOT/'.github/workflows/native-disk-init-import-prepare.yml'),
        native_objects=100,preserved_predecessor_objects=99,assembly_call_sites=34,observer_call_sites=5,
        retained_descriptor_owner_calls=1,retained_descriptor_publication_boundaries=2,new_descriptor_observe_calls=0,
        all_seven_original_boot_boundaries_bound=True,legacy_seven_observer_call_runtime_claimed=False,
        **counts_receipts,reports={**prior['reports'],**reports},component_report=part_receipt,
        host_readback=host_proof,transport_readback=transport_proof,binding_readback=binding_proof,
        original_component_custody=custody,integration_contract=native['boot_observe_integration_binding'],
        stacks=prior['stacks'],actual_guest_boots=42,additional_guest_executions=0,readback_native_executions=0,
        original_component_native_entries=903,production_transport_native_entries=448,
        added_campaign_distinct_native_entries=1351,controlled_transport_provider_calls=216,
        boot_observe_runtime_qualified=True,boot_progress_native_object_count=99,
        boot_progress_runtime_qualified=True,callback_dispatch_runtime_qualified=True,
        import_prepare_runtime_qualified=True,component_standalone_runtime_qualified=False,
        complete_runtime_matrix_qualified=False,full_hia_rewrite_complete=False,full_linux_acceptance='HOLD')
    assert len(result['reports'])==35
    args.output.mkdir(parents=True,exist_ok=False);path=args.output/'report.json'
    path.write_text(json.dumps(result,sort_keys=True,indent=2)+'\n')
    print(json.dumps(dict(status='PASS',source_commit=commit,native_objects=100,campaign_count=35,
        observer_call_sites=5,retained_descriptor_publication_boundaries=2,actual_guest_boots=42,
        report=identity(path)),sort_keys=True))


if __name__=='__main__':main()
