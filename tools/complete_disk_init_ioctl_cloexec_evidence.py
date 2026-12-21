#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Qualify complete saved CLOEXEC guest evidence after an interrupted campaign.

This command preserves the original failed report, executes no guest or syscall,
reuses the original complete memory observer and both original verify_inputs
calls, and records a separate qualification of the saved evidence.
"""
from __future__ import annotations
import argparse,gc,hashlib,importlib,importlib.util,json,re,shutil,sys,time,traceback
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('Saved CLOEXEC evidence completion requires assertions')
SCHEMA='heptakernel.disk-init-ioctl-cloexec-saved-completion.v1'
HELPER_SHA256='787b199ca417146414accd698c9638e456c0d8ab8fc560d6a979471b3a3dcd10'
EXPECTED_CASES={(b,v) for b in ('pc','q35') for v in 'abcd'}
TOTAL_FIELDS=(
    'actual_syscalls','completed_returns','ioctl_calls','cloexec_calls','successful_cloexec_calls',
    'ebadf_returns','enotty_returns','flag_queries','independent_reference_effect_matches',
    'reference_observation_comparisons','exact_register_return_bytes','outer_context_bytes_observed',
    'additional_vector_scratch_bytes_compared','complete_return_register_bytes_compared',
    'exact_intermediate_snapshot_bytes','complete_initial_user_frame_bytes_compared',
    'complete_anonymous_physical_bytes_compared','complete_vfs_context_bytes_compared',
    'whole_vm_publication_bytes_compared')
def strict_equal(left,right):
    return json.dumps(left,sort_keys=True,separators=(',',':'),allow_nan=False)==json.dumps(
        right,sort_keys=True,separators=(',',':'),allow_nan=False)
def load_helpers():
    path=Path(__file__).resolve().with_name('complete_disk_init_owned_path_evidence.py')
    assert hashlib.sha256(path.read_bytes()).hexdigest()==HELPER_SHA256,'saved transport helper changed'
    spec=importlib.util.spec_from_file_location('_heptakernel_saved_transport_helpers',path)
    assert spec and spec.loader
    module=importlib.util.module_from_spec(spec);sys.modules[spec.name]=module;spec.loader.exec_module(module)
    return module
def validate_report(saved):
    assert saved['schema']=='heptakernel.disk-init-ioctl-cloexec-runtime-qualification.v1'
    assert saved['status']=='FAIL' and saved.get('error') is None
    for name in ('runtime_qualified','bounded_ioctl_cloexec_qualified','development_filtered',
                 'live_guest_memory_modified','runtime_test_oracle','runtime_syscall_quota',
                 'general_ioctl_or_execve_qualified'):
        assert saved[name] is False,name
    for name in ('one_runtime_image_for_all_cases','user_program_is_normal_disk_input',
                 'external_readonly_qmp_observation','program_generation_after_input_freeze'):
        assert saved[name] is True,name
    assert type(saved['privileged_host_executions']) is int and saved['privileged_host_executions']==0
    assert type(saved['native_object_count']) is int and saved['native_object_count']==101
    assert type(saved['all_inputs_frozen_monotonic_ns']) is int and saved['all_inputs_frozen_monotonic_ns']>0
    assert saved['full_linux_acceptance']=='HOLD'
    assert saved['source_inputs'] and saved['tools']
    for name in saved['source_inputs']:
        p=Path(name);assert not p.is_absolute() and '..' not in p.parts
    results=saved['results']
    assert len(results)==8 and {(r['case']['board'],r['case']['variant']) for r in results}==EXPECTED_CASES
    assert len({r['case']['name'] for r in results})==8
    for row in results:
        case=row['case'];variant=case['variant'];large=variant in 'ac'
        expected=dict(name=case['board']+'-'+variant,board=case['board'],variant=variant,kind='positive',
            ram_mib=64 if large else 32,block_size=1024 if large else 4096,module_bytes=0 if large else 1024)
        assert strict_equal(case,expected)
        assert row['status']=='PASS' and row.get('error') is None
        assert strict_equal(row['runtime_image'],saved['runtime_image'])
        assert row['disk_unchanged'] is row['external_qmp_quit'] is True
        assert row['guest_memory_or_register_mutation'] is False
        assert row['program_created_after_runtime_and_observer_freeze'] is True
        machine=row['machine']
        assert type(machine['returncode']) is int and machine['returncode']==0 and machine.get('error') is None
        assert machine['stopped_reason']=='user-owned-pause-loop'
        observations=row['observations'];assert observations['status']=='PASS'
        for name in TOTAL_FIELDS:
            assert type(observations[name]) is int and observations[name]>=0,(case['name'],name)
        assert observations['actual_syscalls']==observations['completed_returns']==43
    return results
def validate_interruption(value,report_identity):
    assert value['schema']=='heptakernel.cloexec-r5-interruption-binding.v1'
    assert value['original_report']==report_identity and value['original_status']=='FAIL'
    state,request=value['process_status'],value['cancel_request']
    assert state['state']=='cancelled' and state['cancelled'] is True
    assert type(state['exit_code']) is int and state['exit_code']==-15
    assert state['timed_out'] is False and state['output_complete'] is True
    assert state['job_id']==request['job_id'] and state['launch_nonce']==request['launch_nonce']
    assert type(request['at_unix_ms']) is int and request['at_unix_ms']<=state['at_unix_ms']
    assert value['cancellation_actor_identified'] is False
    return dict(job=state['job_id'],exit_code=-15,cancelled=True,timed_out=False,
                cancellation_actor_identified=False,original_campaign_qualified=False)
def native_origins(root):
    rows={}
    for name,module in tuple(sys.modules.items()):
        path=getattr(module,'__file__',None)
        if path and Path(path).resolve().is_relative_to(root):
            rows[name]=Path(path).resolve()
    return rows
def replay_case(output,old_output,row,saved,built,consumer,reference,helpers):
    old=old_output/row['case']['name'];output.mkdir()
    assert strict_equal(json.loads((old/'report.json').read_bytes()),row)
    launch=helpers.verify_launch(old,row,saved)
    program=helpers.verify_program(old,row,saved,consumer)
    common,support=consumer.common,consumer.support
    symbols=built['physical_binding']['symbols'];machine=row['machine']
    loader,initial,claimed,predicted=common.predictions(machine,symbols,row['fixture'],memory_oracle=consumer.oracle)
    pages=claimed['physical_pages']
    assert strict_equal(machine['user_memory_dump_prediction'],dict(physical_pages=pages,bytes=24576,
        from_actual_loader_records_and_independent_allocator=True,from_native_claim_receipt=False))
    assert strict_equal(machine['owned_stat_page_prediction'],dict(initial_frames=pages,
        anonymous_frames=sorted(predicted['vm'].contents),actual_loader_rows=loader['rows'],
        actual_loader_modules=loader['modules'],original_metadata_sha256=support.sha(initial['metadata']),
        from_requests_and_independent_allocator=True,from_native_reply_or_page_tables=False,
        includes_freed_pages_with_retained_contents=True))
    qmp=helpers.verify_qmp(old,row,support,symbols,pages)
    del loader,initial,claimed,predicted
    for name in ('debug.log','hardware.log'):
        shutil.copyfile(old/name,output/name);assert (old/name).read_bytes()==(output/name).read_bytes()
    module=None if row['module'] is None else Path(row['module']['path'])
    observed=consumer.observe(output,built,row['fixture'],machine,module,reference)
    assert strict_equal(observed,row['observations']) and observed['status']=='PASS'
    outputs={}
    for name in ('expected-calls.json','expected-memory.json','observations.json',
                 'cloexec-calls.json','linux-effect-comparisons.json'):
        assert (old/name).read_bytes()==(output/name).read_bytes(),('original observer replay changed',name)
        outputs[name]=dict(original=helpers.identity(old/name),replayed=helpers.identity(output/name))
    return dict(case=row['case'],status='PASS',saved_case_report=helpers.identity(old/'report.json'),
        launch=launch,program=program,qmp=qmp,observations=observed,replayed_outputs=outputs,
        new_guest_boots=0,new_syscall_executions=0,original_case_files_modified=False)
def aggregate(results,oracle):
    assert len(results)==8 and {(r['case']['board'],r['case']['variant']) for r in results}==EXPECTED_CASES
    observations=[r['observations'] for r in results]
    for row in observations:
        for name in TOTAL_FIELDS:assert type(row[name]) is int and row[name]>=0,name
    totals={name:sum(row[name] for row in observations) for name in TOTAL_FIELDS}
    assert totals['actual_syscalls']==totals['completed_returns']==2*sum(len(oracle.plan(v)) for v in 'abcd')==344
    assert (totals['ioctl_calls'],totals['cloexec_calls'],totals['successful_cloexec_calls'])==(96,64,48)
    assert totals['ebadf_returns']==totals['enotty_returns']==24
    assert totals['independent_reference_effect_matches']==48 and totals['reference_observation_comparisons']==144
    return totals
def main():
    parser=argparse.ArgumentParser(description=__doc__,allow_abbrev=False)
    for name in ('source-root','saved-report','interruption-report','output'):
        parser.add_argument('--'+name,type=Path,required=True)
    for name in ('saved-report-sha256','interruption-sha256'):
        parser.add_argument('--'+name,required=True)
    args=parser.parse_args()
    for name,value in vars(args).items():
        if isinstance(value,Path):setattr(args,name,value.resolve())
    assert all(re.fullmatch('[0-9a-f]{64}',v) for v in (args.saved_report_sha256,args.interruption_sha256))
    helpers=load_helpers();identity,write=helpers.identity,helpers.write
    source,old_output=args.source_root,args.saved_report.parent
    assert args.saved_report.name=='report.json' and not args.output.exists()
    for root in (source,old_output,Path(__file__).resolve().parents[1]):
        assert not args.output.is_relative_to(root) and not root.is_relative_to(args.output)
    saved_id=identity(args.saved_report);assert saved_id['sha256']==args.saved_report_sha256
    interrupted_id=identity(args.interruption_report);assert interrupted_id['sha256']==args.interruption_sha256
    saved_raw=args.saved_report.read_bytes();saved=json.loads(saved_raw)
    assert saved['output']==str(old_output)
    rows=validate_report(saved)
    interrupted=json.loads(args.interruption_report.read_bytes())
    historical_job=validate_interruption(interrupted,saved_id)
    original_files=helpers.inventory(old_output)
    args.output.mkdir(parents=True)
    report=dict(schema=SCHEMA,status='RUNNING',saved_evidence_qualified=False,
        original_campaign_qualified=False,original_make_target_exit_zero=False,
        new_guest_boots=0,new_syscall_executions=0,new_qmp_commands=0,
        historical_guest_boots=8,historical_job=historical_job,
        original_report=saved_id,interruption=interrupted_id,native_source_root=str(source),
        runtime_report=saved['runtime_report'],runtime_image=saved['runtime_image'],
        linux_reference_report=saved['linux_reference_report'],replay_driver=identity(__file__),
        transport_helpers=identity(helpers.__file__),python=identity(Path(sys.executable).resolve()),
        native_verifier_replaced=False,native_source_paths_rewritten=False,original_receipts_modified=False,
        full_linux_acceptance='HOLD',original_verify_inputs_calls=0,stages=[],results=[],
        command=[str(Path(__file__).resolve()),*sys.argv[1:]])
    write(args.output/'original-evidence-inventory.json',original_files)
    started=time.monotonic()
    def phase(name):
        report['stages'].append(dict(name=name,monotonic_ns=time.monotonic_ns()))
        write(args.output/'report.json',report)
    saved_path=list(sys.path)
    try:
        phase('load-original-source-and-reference')
        assert report['python']==saved['tools']['python']
        sys.path[:0]=[str(source/'tests'),str(source/'tools')]
        consumer=importlib.import_module('test_disk_init_ioctl_cloexec_runtime')
        ordinary,support=consumer.ordinary,consumer.support
        assert consumer.ROOT==ordinary.ROOT==support.ROOT==support.runtime.ROOT==source
        assert identity(consumer.__file__)==saved['source_inputs']['tests/test_disk_init_ioctl_cloexec_runtime.py']
        functions=helpers.freeze_functions(source)
        origins={name:identity(path) for name,path in native_origins(source).items()}
        assert origins and all(Path(row['path']).is_relative_to(source) for row in origins.values())
        expected_paths={str(path.relative_to(source)) for path in ordinary.source_paths()}
        expected_paths.add(str(consumer.linux_reference.SOURCE.relative_to(source)))
        assert set(saved['source_inputs'])==expected_paths
        assert identity(saved['runtime_report']['path'])==saved['runtime_report']
        runtime_raw=Path(saved['runtime_report']['path']).read_bytes();built=json.loads(runtime_raw)
        assert built['status']=='BUILT' and built['runtime_qualified'] is False
        assert built['native_linked_object_count']==built['native']['linked_object_count']==101
        assert built['executable']['image']==saved['runtime_image']
        assert saved['all_inputs_frozen_monotonic_ns']>built['image_frozen_monotonic_ns']
        contract=built['native']['usercopy_frame']['binding']['contract']
        assert contract['owned_ioctl_commands']==[0x541b,0x5450,0x5451]
        assert contract['descriptor_cloexec']['provider']=='vfs_dupfd_syscalls'
        assert contract['descriptor_cloexec']['argument_pointer_ignored'] is True
        records=built['native']['usercopy_frame']['native']['contract']['records']
        imported=[r for r in records if r['kind']==1 and r['name']=='vfs_dupfd_syscalls']
        assert len(imported)==1 and (imported[0]['parameters'],imported[0]['result'],imported[0]['effects'])==([6,7,7],3,14)
        built={key:built[key] for key in ('physical_binding','executable','image_frozen_monotonic_ns','artifact_manifest')}
        del contract,records,imported;gc.collect()
        assert identity(saved['linux_reference_report']['path'])==saved['linux_reference_report']
        reference_raw=Path(saved['linux_reference_report']['path']).read_bytes();reference=json.loads(reference_raw)
        assert reference['schema']=='heptakernel.linux-owned-cloexec-reference.v1' and reference['status']=='PASS'
        reference_receipt=consumer.linux_reference.verify_saved(reference)
        assert strict_equal(reference_receipt,saved['linux_reference_readback'])
        phase('original-verify-inputs-before-replay')
        ordinary.verify_inputs(saved);report['original_verify_inputs_calls']+=1
        report.update(module_origins=origins,source_inputs_count=len(expected_paths),
            verifier_functions=[dict(module=name,attribute=attribute,source=identity(sys.modules[name].__file__))
                                for name,attribute in sorted(functions)],
            original_complete_observer=identity(consumer.__file__),original_common_observer=identity(consumer.common.__file__))
        for row in rows:
            phase('replay-'+row['case']['name'])
            report['results'].append(replay_case(args.output/row['case']['name'],old_output,row,saved,built,consumer,reference,helpers))
        report['replayed_totals']=aggregate(report['results'],consumer.oracle)
        phase('original-reference-and-inputs-after-replay')
        assert strict_equal(consumer.linux_reference.verify_saved(reference),reference_receipt)
        ordinary.verify_inputs(saved);report['original_verify_inputs_calls']+=1
        assert report['original_verify_inputs_calls']==2
        assert {name:identity(path) for name,path in native_origins(source).items()}==origins
        for (name,attribute),function in functions.items():
            assert getattr(sys.modules[name],attribute) is function,(name,attribute,'original verifier changed')
        assert Path(saved['runtime_report']['path']).read_bytes()==runtime_raw
        assert Path(saved['linux_reference_report']['path']).read_bytes()==reference_raw
        assert args.saved_report.read_bytes()==saved_raw and identity(args.interruption_report)==interrupted_id
        assert helpers.inventory(old_output)==original_files,'original saved evidence changed'
        assert identity(__file__)==report['replay_driver'] and identity(helpers.__file__)==report['transport_helpers']
        assert identity(Path(sys.executable).resolve())==report['python']
        shutil.copyfile(__file__,args.output/'completion-source.py')
        shutil.copyfile(helpers.__file__,args.output/'transport-source.py')
        artifacts=helpers.inventory(args.output);artifacts.pop('report.json')
        write(args.output/'artifact-manifest.json',artifacts)
        report.update(status='PASS',saved_evidence_qualified=True,
            historical_completed_returns=report['replayed_totals']['completed_returns'],
            complete_memory_oracle_replayed=True,complete_qmp_records_rebound=True,
            two_original_verify_inputs_completed=True,linux_reference_replayed_twice=True,
            all_saved_evidence_reread=True,all_source_and_function_bindings_retained=True,
            original_failed_campaign_and_cancelled_job_unchanged=True,
            full_native_artifact_closure_required_externally=True,
            artifact_manifest=identity(args.output/'artifact-manifest.json'),elapsed=time.monotonic()-started)
        phase('saved-evidence-qualification-complete')
    except BaseException as error:
        report.update(status='FAIL',saved_evidence_qualified=False,error=repr(error),
            traceback=traceback.format_exc(),elapsed=time.monotonic()-started)
        raise
    finally:
        sys.path[:]=saved_path;write(args.output/'report.json',report)
    print(json.dumps(dict(status=report['status'],qualification='saved-evidence-completion',
        original_campaign_qualified=False,new_guest_boots=0,new_syscall_executions=0,
        historical_completed_returns=report['historical_completed_returns'],report=str(args.output/'report.json'))))
if __name__=='__main__':main()
