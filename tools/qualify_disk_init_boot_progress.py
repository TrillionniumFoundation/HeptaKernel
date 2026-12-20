#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Authenticate the retained 30 campaigns and two v2 boot-progress campaigns."""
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
    raise SystemExit('Boot-progress qualification requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import build_disk_init_runtime as runtime
import disk_init_boot_progress_runtime_build_support as owner
import disk_init_boot_progress_build_support as component
import test_disk_init_boot_progress as host_test
from qualify_disk_init_callback_dispatch import source_inputs,verified_receipt
from qualify_disk_init_descriptor_start import identity,authenticated,check_count_inventory

IMPORTED_COMMIT='e6627d5dd3b84d383c7e27587157c85d6e0fe327'
IMPORTED_BLOBS={
    'src/disk_init_boot_progress.hepta':'7055f90fecc4ed7751a2c84ccf33812724e159f3',
    'compatibility/disk-init-boot-progress-abi.json':'28d8a9bb17138d5d3d3af47c82bb2777f2f233be',
    'tests/disk_init_boot_progress_build_support.py':'b1b0f30914b7308356093aa257af3d8ece65db3f',
    'tests/test_disk_init_boot_progress.py':'d15c34f4253b9cc1aea5cdbbc9567875e0cf9d82',
    'docs/native-disk-init-boot-progress.md':'0e7563eeb137e8a994f9ece04f459dd3ddfeb65c',
}


def imported_source_identity(commit):
    rows={}
    for name,expected in IMPORTED_BLOBS.items():
        path=ROOT/name;raw=path.read_bytes()
        blob=hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()
        assert blob==expected
        assert subprocess.check_output(['git','show',commit+':'+name])==raw
        rows[name]=dict(identity(path),git_blob=blob)
    return dict(original_commit=IMPORTED_COMMIT,files=rows,original_bytes_unchanged=True)


def compiled_source_readback(compiled,library,binding,part,source):
    path=Path(compiled['path']).resolve();raw=host_test.inspect_caller(compiled)
    assert raw==path.read_bytes() and compiled['abi']==part['caller']['abi']
    assert compiled['compiler_sha256']==part['compilers']['disjoint']['sha256']
    assert compiled['empty_PATH_identical_compiles']==2
    assert Path(compiled['path']).with_suffix('.hepta').read_bytes()==source
    assert component.sha(source)==compiled['source_sha256']
    for index in range(2):
        assert path.with_name(f'control.compile-{index}.stdout').read_bytes()==raw
        assert path.with_name(f'control.compile-{index}.stderr').read_bytes()==b''
    verified_receipt(library)
    assert component.text_bindings({component.EXPORT:compiled},library['path'])==binding
    assert component.elf(Path(library['path']).read_bytes())['sections']['.hia.abi']['data']==\
        component.elf(raw)['sections']['.hia.abi']['data']


def trace_observation(row):
    before=[bytes.fromhex(raw)[host_test.GUARD:-host_test.GUARD]
            for raw in row['before_guarded_hex']]
    after=[bytes.fromhex(raw)[host_test.GUARD:-host_test.GUARD]
           for raw in row['after_guarded_hex']]
    result,expected=host_test.prediction(before,row['lengths'],row['event'])
    return dict(actual=row['actual'],expected_result=result,normal_return=True,
        difference_observed=(row['actual']!=result or after!=expected),guards_unchanged=True,
        actual_root_sha256=list(map(component.sha,after)),
        expected_root_sha256=list(map(component.sha,expected)))


def host_readback(report,part,part_receipt):
    assert report['schema']=='heptakernel.disk-init-boot-progress-host.v1' and report['status']=='PASS'
    assert report['native_report']==part_receipt
    counts=dict(original_campaign_calls=1167,original_control_witness_calls=36,
        attempted_original_calls=1203,actual_original_calls=1203,unmodified_coordinator_calls=1203,
        unmodified_admitted_event_returns=1155,unmodified_refusals=48,
        unmodified_shape_refusals=22,unmodified_event_refusals=26,
        attempted_compiled_control_calls=36,actual_compiled_control_calls=36,
        compiled_source_variants=36,compiled_normal_return_calls=36,total_native_coordinator_calls=1239,
        protected_original_calls=47,compiled_early_read_fault_entries=1,
        protected_high_word_length_refusals=4,protected_unknown_event_refusals=23,
        instrumented_inaccessible_entries=48,total_native_function_entries=1287,
        repeated_same_allocation_calls=24,deliberate_memory_faults=1)
    assert all(report[key]==value for key,value in counts.items())
    assert report['guest_executions']==report['provider_calls']==report['actual_device_io_calls']==0
    assert report['privileged_host_executions']==report['terminal_executions']==report['machine_code_mutations']==0
    assert report['runtime_qualified'] is report['boot_stack_qualified'] is report['physical_provenance_qualified'] is False
    assert report['architectural_user_return'] is False and report['full_linux_acceptance']=='HOLD'
    directory=Path(report['output']).resolve()
    for key,name in (('trace','calls.jsonl.gz'),('attempts','attempts.jsonl'),
                     ('seed','seed.bin'),('case_inventory','case-inventory.json'),
                     ('artifact_manifest','artifacts.json')):
        assert Path(report[key]['path']).resolve()==directory/name
        verified_receipt(report[key])
    replay=host_test.verify_saved(report['trace']['path'])
    assert replay==report['independent_trace_readback'] and replay['normal_return_calls']==1239
    assert replay['native_calls_added']==0
    with gzip.open(report['trace']['path'],'rt',encoding='utf-8') as stream:
        rows=[json.loads(line) for line in stream]
    by_id={row['id']:row for row in rows};assert len(by_id)==len(rows)==1239
    cases=[]
    for row in rows:
        if row['kind']=='compiled-control':continue
        before=bytes.fromhex(row['before_guarded_hex'][0])[64:-64]
        after=bytes.fromhex(row['after_guarded_hex'][0])[64:-64]
        cases.append(dict(id=row['id'],kind=row['kind'],category=row['category'],
            lengths=row['lengths'],event=row['event'],result=row['actual'],
            admitted_event=host_test.admitted(row['lengths'],row['event']),
            normal_return=True,replay_of=row['replay_of'],
            complete_owned_payload_bytes_compared=len(after),guard_bytes_compared=256,
            before_import_count=host_test.word(before,56),after_import_count=host_test.word(after,56),
            before_entry_count=host_test.word(before,104),after_entry_count=host_test.word(after,104)))
    assert cases==report['cases'] and len(cases)==1203
    assert report['original_campaign_categories']==replay['original_campaign_categories']
    assert report['preserved_runtime_bytes_by_event']=={'2':504,'4':496,'11':496,'14':504}
    source=component.SOURCE.read_bytes()
    assert len(report['compiled_controls'])==len(host_test.controls())==36
    for index,(row,change) in enumerate(zip(report['compiled_controls'],host_test.controls(),strict=True)):
        assert row['name']==change['name'] and row['source_change']==change
        assert Path(row['native']['path']).resolve()==directory/f'control-{index}'/'control.o'
        compiled_source_readback(row['native'],row['linked']['library'],row['linked']['text_binding'],
                                part,host_test.changed_source(source,change))
        assert row['original_witness']==trace_observation(by_id['witness/'+change['name']])
        assert row['observation']==trace_observation(by_id['control/'+change['name']])
        assert row['original_witness']['difference_observed'] is False
        assert row['observation']['difference_observed'] is True
    protected=report['protected_shapes']
    assert (protected['original_calls'],protected['high_word_length_refusals'],
            protected['unknown_event_refusals'],protected['compiled_fault_entries'])==(47,4,23,1)
    assert protected['full_declared_virtual_extents_reserved'] is True
    assert protected['ordinary_mutbuf_entries'] is False
    assert protected['protection_catches_payload_reads_and_writes'] is True
    original=authenticated(protected['original_report'])
    assert original['status']=='PASS' and original['library']==part['shared_library']
    assert original['native_calls']==47 and original['guest_executions']==0
    assert original['exact_cases']==host_test.protected_shapes()
    assert original['deliberately_inaccessible_payloads'] is True
    assert original['ordinary_mutbuf_entry'] is False
    assert original['complete_declared_virtual_extents_reserved'] is True
    assert original['payload_reads_and_writes_excluded_by_protection'] is True
    assert original['loaded_native_text_reread'] is True
    verified_receipt(protected['original_attempts'])
    attempts=[json.loads(line) for line in Path(protected['original_attempts']['path']).read_text().splitlines()]
    assert len(attempts)==94 and len(original['calls'])==47
    for index,(case,row) in enumerate(zip(host_test.protected_shapes(),original['calls'],strict=True)):
        assert {key:row[key] for key in case}==case
        assert row['normal_return'] is True and row['actual']==host_test.MASK-21
        assert attempts[2*index]==dict(case,mappings=row['mappings'],stage='before_call')
        assert attempts[2*index+1]==dict(name=case['name'],stage='returned',actual=host_test.MASK-21)
        assert len(row['mappings'])==1
        mapping=row['mappings'][0];length=case['lengths'][0]
        assert mapping['declared_length']==length
        assert mapping['reserved_payload_bytes']>=max(512,length)
        page=(mapping['bytes']-mapping['reserved_payload_bytes'])//2
        assert page>=4096 and page&(page-1)==0
        assert mapping['bytes']==mapping['reserved_payload_bytes']+2*page
        assert mapping['payload']==mapping['base']+page
    early=authenticated(protected['compiled_early_read_control'])
    assert early['status']=='FAULT_OBSERVED' and early['signal'] in (7,11)
    assert early['native_calls']==1 and early['normal_returns']==early['machine_code_mutations']==0
    assert early['privileged_operations'] is False
    change=dict(name='read-before-shape-gate',function=component.EXPORT,
        old='  runtime_bytes:usize = buffer.len(runtime)',
        new='  early_at:usize = const() {"value":0}\n  early_byte:u8 = buffer.load(runtime,early_at)\n  runtime_bytes:usize = buffer.len(runtime)')
    assert early['source_change']==change
    compiled_source_readback(early['compiled'],early['library'],early['text_binding'],
                            part,host_test.changed_source(source,change))
    verified_receipt(early['attempts'])
    early_attempts=[json.loads(line) for line in Path(early['attempts']['path']).read_text().splitlines()]
    assert len(early_attempts)==1
    before=early_attempts[0]
    assert before['name']=='early-payload-read' and before['stage']=='before_call'
    assert before['lengths']==[512] and before['event']==(1<<32)+4
    assert len(before['mappings'])==1 and before['mappings'][0]['reserved_payload_bytes']>=512
    assert not Path(early['attempts']['path']).with_name('report.json').exists()
    fault_commands=[]
    for command in report['commands']:
        verified_receipt(command['stdout']);verified_receipt(command['stderr'])
        if command['returncode']:
            fault_commands.append(command)
            assert command['returncode']==-early['signal']
            assert command['argv']==[report['tools']['python']['path'],'-I','-S','-B',
                str(ROOT/'tests/test_disk_init_boot_progress.py'),'--protected-shapes',
                early['library']['path'],str(Path(early['attempts']['path']).parent),'--early-read-control']
        else:assert command['stderr']['bytes']==0
    assert len(fault_commands)==1
    for receipt in report['tools'].values():verified_receipt(receipt)
    artifacts=authenticated(report['artifact_manifest'])
    for name,receipt in artifacts.items():
        assert not Path(name).is_absolute() and '..' not in Path(name).parts
        assert Path(receipt['path']).resolve()==directory/name
        verified_receipt(receipt)
    assert report['standalone_stack_receipt']==part['stack']
    for key in ('full_declared_buffer_extents_allocated','full_u64_event_and_selected_counter_observed',
                'both_selected_counter_wraps_observed','event14_is_ordinary_return_one',
                'shape_gate_exact_source_bound','all_sources_tools_objects_loaded_text_and_saved_roots_reread',
                'standalone_stack_is_not_boot_stack_proof','full_runtime_binding_and_boot_stack_qualification_pending'):
        assert report[key] is True,key
    return dict(ordinary_native_returns_replayed=1239,protected_original_refusals_replayed=47,
        compiled_semantic_controls_authenticated=36,compiled_early_read_fault_entries_authenticated=1,
        original_component_entries=1250,total_native_entries_authenticated=1287,
        artifact_files_reread=len(artifacts),native_executions_added=0,
        standalone_runtime_qualified=False)


def binding_readback(report,built,part_receipt):
    assert report['schema']=='heptakernel.disk-init-boot-progress-runtime-binding.v2'
    assert report['status']=='PASS' and report['native_object_count']==99
    assert report['current_native_object_count']==report['current_runtime_native_object_count']==100
    assert report['preserved_predecessor_objects']==98 and report['actual_all_native_call_sites']==34
    assert report['actual_boot_progress_call_sites']==3 and report['retained_phase4_call_sites']==1
    assert report['new_phase4_progress_calls']==0 and report['all_four_original_boot_boundaries_bound'] is True
    assert report['legacy_four_progress_call_runtime_claimed'] is False
    assert report['component_report']==part_receipt
    assert report['source_inputs']==built['source_inputs']
    assert report['native_progress_source']==built['native']['boot_progress']['binding']['source']
    assert report['transport']==built['native_boot_progress_binding']
    assert report['physical']==built['physical_binding']['native_boot_progress_containment']
    assert report['phase4_compatibility']==built['native']['boot_progress_integration_binding']
    assert report['native_executions']==report['guest_executions']==report['changed_image_executions']==0
    assert report['architectural_entry_return_executed'] is report['runtime_qualified'] is False
    controls=report['controls']
    assert report['rejected_controls']==len(controls)==len({row['name'] for row in controls})==136
    assert all(row['status']=='REJECT' for row in controls)
    symbols=built['physical_binding']['symbols'];paths=[built['executable'][key]['path'] for key in ('linked','image')]
    assert runtime.boot_progress_binding(*paths,symbols)==report['transport']
    expected=Counter(runtime.CALLS.values())
    assert Counter(row['target_symbol'] for row in built['native_call_binding'].values())==expected
    assert len(expected)==28 and sum(expected.values())==34 and expected[component.EXPORT]==3
    assert expected[owner.base.EXPORTS['import_prepare']]==1
    proof=built['boot_stack_proof']
    assert proof['status']=='PASS' and proof['candidate_only'] is False and proof['native_regions']==100
    assert proof['minimum_capacity_multiple']==3 and proof['additional_reserve_bytes']==4096
    assert proof['configured_stack_bytes']==proof['evaluated_stack_bytes']==65536
    assert proof['required_stack_bytes']==3*proof['maximum_stack_bytes']+4096<=65536
    assert report['boot_stack']=={key:proof[key] for key in report['boot_stack']}
    functions=[row for row in proof['functions'] if row['name']==component.EXPORT]
    assert len(functions)==1
    function=functions[0]
    assert function['start']==symbols[component.EXPORT]
    assert function['bytes']==report['boot_progress_export_stack_bytes']==built['native']['boot_progress']['stack']['export_stack_bytes']
    sites={symbols[stage+'_progress_call_site']:stage for stage in ('memory','enter','return')}
    callers=[call for row in proof['functions'] for call in row['calls'] if call['target']==symbols[component.EXPORT]]
    assert len(callers)==3 and {row['address'] for row in callers}==set(sites)
    assert all(call['bound']==call['caller_debt']+8+function['bytes']<=proof['maximum_stack_bytes'] for call in callers)
    assert report['boot_progress_call_stack_bytes']=={sites[row['address']]:row['bound'] for row in callers}
    return dict(rejected_controls_authenticated=136,progress_call_sites=3,
        retained_phase4_call_sites=1,new_phase4_progress_calls=0,
        native_executions_added=0,all_four_original_boot_boundaries_bound=True)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('runtime-report','prior-qualification','host-report','binding-report','output'):
        parser.add_argument('--'+name,type=Path,required=True)
    parser.add_argument('--source-commit',required=True)
    args=parser.parse_args()
    assert Path.cwd().resolve()==ROOT and re.fullmatch('[0-9a-f]{40}',args.source_commit)
    commit=subprocess.check_output(['git','rev-parse','HEAD'],text=True).strip()
    assert commit==args.source_commit
    subprocess.run(['git','diff','--exit-code'],check=True)
    subprocess.run(['git','diff','--cached','--exit-code'],check=True)
    runtime_id=identity(args.runtime_report);built=runtime.verify_runtime(args.runtime_report)
    current=built['native'];native=runtime.native.read_preserved_runtime(current)
    assert current['schema']==runtime.native.SCHEMA and current['linked_object_count']==100
    assert native['schema']==owner.SCHEMA and native['linked_object_count']==99
    assert current['object_paths'][:99]==native['object_paths']
    assert current['object_sha256'][:99]==native['object_sha256']
    previous=owner.read_preserved_runtime(native)
    assert previous['linked_object_count']==98
    assert native['object_paths'][:98]==previous['object_paths']
    assert native['object_sha256'][:98]==previous['object_sha256']
    prior_id=identity(args.prior_qualification);prior=authenticated(prior_id)
    assert prior['schema']=='heptakernel.disk-init-callback-dispatch-runtime-ci.v1' and prior['status']=='PASS'
    assert prior['source_commit']==commit and prior['runtime']==runtime_id
    assert prior['campaign_count']==len(prior['reports'])==30 and prior['actual_guest_boots']==42
    assert prior['native_objects']==100 and prior['assembly_call_sites']==34
    assert prior['callback_dispatch_native_object_count']==98
    assert prior['callback_dispatch_runtime_qualified'] is prior['import_prepare_runtime_qualified'] is True
    assert prior['boot_progress_runtime_qualified'] is False
    assert prior['full_linux_acceptance']=='HOLD' and prior['full_hia_rewrite_complete'] is False
    verified_receipt(prior['checker'])
    assert prior['checker']==identity(ROOT/'tools/qualify_disk_init_callback_dispatch.py')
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
    part_receipt=native['boot_progress_report'];part=authenticated(part_receipt)
    assert part==native['boot_progress'];component.verify(part)
    reports={}
    for name,path in (('host',args.host_report),('binding',args.binding_report)):
        receipt=identity(path);report=authenticated(receipt)
        assert report['status']=='PASS' and report['full_linux_acceptance']=='HOLD'
        reports['progress-'+name]=dict(receipt=receipt,report=report)
    host=reports['progress-host']['report']
    assert Path(host['output']).resolve()==args.host_report.resolve().parent
    source_inputs(host,host['output'],built,commit)
    assert set(host['source_inputs'])=={str(path.relative_to(ROOT)) for path in host_test.source_paths()}
    host_proof=host_readback(host,part,part_receipt)
    binding=reports['progress-binding']['report']
    assert binding['runtime_report']==runtime_id
    binding_proof=binding_readback(binding,built,part_receipt)
    custody=imported_source_identity(commit)
    for name in ('boot','fault','syscall_exit','callback_finish'):
        assert prior['stacks'][name]==built[name+'_stack_proof']
    source_inputs(built,built['output'],built,commit)
    for relative in ('tools/qualify_disk_init_boot_progress.py',
                     'tests/test_disk_init_boot_progress_runtime_binding.py',
                     'compatibility/disk-init-boot-progress-runtime-abi.json',
                     '.github/workflows/native-disk-init-import-prepare.yml'):
        assert subprocess.check_output(['git','show',commit+':'+relative])==(ROOT/relative).read_bytes()
    verified_receipt(runtime_id);verified_receipt(prior_id)
    for receipt in counts_receipts.values():verified_receipt(receipt)
    for row in reports.values():assert authenticated(row['receipt'])==row['report']
    assert subprocess.check_output(['git','rev-parse','HEAD'],text=True).strip()==commit
    subprocess.run(['git','diff','--exit-code'],check=True)
    subprocess.run(['git','diff','--cached','--exit-code'],check=True)
    result=dict(schema='heptakernel.disk-init-boot-progress-runtime-ci.v2',status='PASS',source_commit=commit,
        runtime=runtime_id,prior_qualification=prior_id,prior_campaign_count=30,added_campaign_count=2,
        campaign_count=32,checker=identity(__file__),
        workflow=identity(ROOT/'.github/workflows/native-disk-init-import-prepare.yml'),
        native_objects=100,preserved_predecessor_objects=98,assembly_call_sites=34,
        progress_call_sites=3,retained_phase4_calls=1,new_phase4_progress_calls=0,
        all_four_original_boot_boundaries_bound=True,legacy_four_progress_call_runtime_claimed=False,
        **counts_receipts,reports={**prior['reports'],**reports},
        component_report=part_receipt,host_readback=host_proof,binding_readback=binding_proof,
        original_component_custody=custody,integration_contract=native['boot_progress_integration_binding'],
        stacks=prior['stacks'],actual_guest_boots=42,additional_guest_executions=0,readback_native_executions=0,
        boot_progress_native_object_count=99,boot_observe_runtime_qualified=False,
        boot_progress_runtime_qualified=True,callback_dispatch_runtime_qualified=True,
        import_prepare_runtime_qualified=True,component_standalone_runtime_qualified=False,
        complete_runtime_matrix_qualified=False,full_hia_rewrite_complete=False,full_linux_acceptance='HOLD')
    assert len(result['reports'])==32
    args.output.mkdir(parents=True,exist_ok=False)
    path=args.output/'report.json';path.write_text(json.dumps(result,sort_keys=True,indent=2)+'\n')
    print(json.dumps(dict(status='PASS',source_commit=commit,native_objects=100,campaign_count=32,
        progress_call_sites=3,retained_phase4_calls=1,actual_guest_boots=42,report=identity(path)),sort_keys=True))


if __name__=='__main__':main()
