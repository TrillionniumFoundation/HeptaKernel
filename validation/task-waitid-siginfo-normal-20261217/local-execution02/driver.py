#!/usr/bin/env python3
"""Execute the frozen ordinary formatter qualification on this local host."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import resource
import signal
import subprocess
import sys
import time
import traceback

BASE=Path(__file__).resolve().parent
ROOT=BASE/'source'
OUTPUT=Path('/tmp/heptakernel-284970-formatter113-execution02')
PREFLIGHT=BASE/'preflight-original.json'
PLAN=BASE/'frozen-plan-execution02.json'

def identity(path):
    p=Path(path).resolve();raw=p.read_bytes()
    return dict(path=str(p),bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest(),
        git_blob=hashlib.sha1(b'blob '+str(len(raw)).encode()+bytes([0])+raw).hexdigest())

def write(path,value):
    path=Path(path);temporary=path.with_name(path.name+'.new')
    with temporary.open('w') as stream:
        stream.write(json.dumps(value,sort_keys=True,indent=2)+'\n');stream.flush();os.fsync(stream.fileno())
    temporary.replace(path)

def source_and_tools_unchanged(preflight):
    for name,row in preflight['complete_source_superset'].items():assert identity(ROOT/name)==row,name
    for key in ('core_compiler','disjoint_compiler','original_disjoint_report'):
        row=preflight[key];assert identity(row['path'])==row,key
    for name,row in preflight['host_tools'].items():assert identity(row['path'])==row,name
    assert identity(sys.executable)==preflight['python']['executable']
    assert sys.version==preflight['python']['version']
    assert list(os.uname())==preflight['uname']

def partial_host(report):
    phase=next((p for p in report['phases'] if p['label']=='host'),None)
    if phase is None or phase.get('pid') is None:
        return dict(status='NOT_STARTED',attempts=0,returns=0,verified=0,completed_control_compiler_invocations=0)
    try:
        path=OUTPUT/'host/report.json';host=json.loads(path.read_bytes())
        values=[host[k] for k in ('native_entry_attempts','native_entry_returns','verified_entries')]
        assert all(type(x) is int for x in values) and 0<=values[2]<=values[1]<=values[0]
        return dict(status=host['status'],attempts=values[0],returns=values[1],verified=values[2],
            completed_control_compiler_invocations=host['completed_control_compiler_invocations'],report=identity(path))
    except BaseException as error:
        return dict(status='UNOBSERVED',attempts=None,returns=None,verified=None,
            completed_control_compiler_invocations=None,error=repr(error))

def finish_process_group(process,grace_seconds=5.0,kill_seconds=5.0):
    """Confirm our isolated child and its process group have stopped."""
    receipt=dict(pid=process.pid,status='UNKNOWN',leader_returncode=None,group_absent=False,
        signals=[],errors=[],cleanup_started_monotonic=time.monotonic())
    def inspect():
        receipt['leader_returncode']=process.poll()
        try:os.killpg(process.pid,0);receipt['group_absent']=False
        except ProcessLookupError:receipt['group_absent']=True
        return receipt['leader_returncode'] is not None and receipt['group_absent']
    def wait_until(deadline):
        while True:
            if inspect():return True
            remaining=deadline-time.monotonic()
            if remaining<=0:return False
            time.sleep(min(0.02,remaining))
    try:
        if inspect():
            receipt['status']='TERMINAL_CONFIRMED';return receipt
        for sig,seconds in ((signal.SIGTERM,grace_seconds),(signal.SIGKILL,kill_seconds)):
            try:
                os.killpg(process.pid,sig)
                receipt['signals'].append(dict(signal=int(sig),outcome='DELIVERED'))
            except ProcessLookupError:
                receipt['signals'].append(dict(signal=int(sig),outcome='GROUP_ALREADY_ABSENT'))
            if wait_until(time.monotonic()+seconds):
                receipt['status']='TERMINAL_CONFIRMED';break
        inspect()
    except BaseException as error:
        receipt['errors'].append(repr(error))
        try:
            os.killpg(process.pid,signal.SIGKILL)
            receipt['signals'].append(dict(signal=int(signal.SIGKILL),outcome='DELIVERED_AFTER_ERROR'))
        except ProcessLookupError:
            receipt['signals'].append(dict(signal=int(signal.SIGKILL),outcome='GROUP_ALREADY_ABSENT'))
        except BaseException as kill_error:receipt['errors'].append(repr(kill_error))
        try:
            if wait_until(time.monotonic()+kill_seconds):receipt['status']='TERMINAL_CONFIRMED'
        except BaseException as inspect_error:receipt['errors'].append(repr(inspect_error))
    finally:
        receipt['elapsed_seconds']=time.monotonic()-receipt['cleanup_started_monotonic']
    return receipt

def execute_phase(spec,phase,commands,save,child_limits):
    """Keep process termination independent of every evidence-write operation."""
    label=spec['label'];start=time.monotonic();process=None;failure=None
    stdout=commands/(label+'.stdout');stderr=commands/(label+'.stderr')
    phase['evidence_errors']=[]
    try:
        with stdout.open('xb') as out,stderr.open('xb') as err:
            try:
                process=subprocess.Popen(spec['argv'],cwd=ROOT,
                    env={'PATH':'/usr/local/bin:/usr/bin:/bin','LANG':'C.UTF-8','LC_ALL':'C.UTF-8'},
                    stdout=out,stderr=err,start_new_session=True,preexec_fn=child_limits)
                phase.update(pid=process.pid,status='RUNNING');save()
                try:phase['wait_returncode']=process.wait(timeout=spec['timeout_seconds'])
                except subprocess.TimeoutExpired:phase['wall_timeout']=True
            finally:
                if process is not None:
                    phase['termination']=finish_process_group(process)
                    phase['returncode']=phase['termination']['leader_returncode']
    except BaseException as error:
        failure=error;phase['execution_error']=repr(error)
    finally:
        phase['elapsed_seconds']=time.monotonic()-start
        terminal=phase.get('termination',{}).get('status')=='TERMINAL_CONFIRMED'
        unexpected_group_cleanup=bool(phase.get('termination',{}).get('signals')) and 'wait_returncode' in phase
        phase['unexpected_group_cleanup_after_wait']=unexpected_group_cleanup
        phase['status']=('PASS' if failure is None and terminal and phase.get('returncode')==0
            and not phase.get('wall_timeout') and not unexpected_group_cleanup else
            'UNKNOWN' if process is not None and not terminal else 'FAIL')
        for key,path in (('stdout',stdout),('stderr',stderr)):
            try:
                if path.is_file():phase[key]=identity(path)
            except BaseException as error:phase['evidence_errors'].append(dict(stage=key,error=repr(error)))
        if phase.get('returncode') is not None:
            try:
                exit_path=commands/(label+'.exit');exit_path.write_text(str(phase['returncode'])+'\n')
                phase['exit']=identity(exit_path)
            except BaseException as error:phase['evidence_errors'].append(dict(stage='exit',error=repr(error)))
        if phase['evidence_errors'] and phase['status']=='PASS':phase['status']='FAIL'
        try:save()
        except BaseException as error:
            phase['evidence_errors'].append(dict(stage='phase-save',error=repr(error)))
            if phase['status']=='PASS':phase['status']='FAIL'
            if failure is None:failure=error
    if failure is not None:raise failure
    assert phase['status']=='PASS',(label,phase)
    return phase

def run():
    preflight=json.loads(PREFLIGHT.read_bytes());plan=json.loads(PLAN.read_bytes())
    assert preflight['status']=='SOURCE_AND_ORIGINAL_COMPILER_STATIC_BINDING_PASS'
    assert identity(PREFLIGHT)==plan['preflight'] and identity(__file__)==plan['driver']
    assert sys.version_info[:2]==(3,12) and sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode
    assert __debug__ and not sys.flags.optimize
    source_and_tools_unchanged(preflight)
    for row in plan['original_compiler_files']:
        assert identity(row['path'])==row
    OUTPUT.mkdir(parents=True,exist_ok=False)
    commands=OUTPUT/'commands';commands.mkdir()
    report=dict(schema='heptakernel.local-owned-formatter-execution.v1',status='RUNNING',
        execution_key=plan['execution_key'],execution_origin='fresh local qualification',
        source_commit=preflight['source_commit'],source_tree=preflight['source_tree'],
        source_root=str(ROOT),output=str(OUTPUT),frozen_plan=identity(PLAN),preflight=identity(PREFLIGHT),
        python=preflight['python'],host_tools=preflight['host_tools'],uname=preflight['uname'],
        compiler_origin_artifact_id=17207530102,compiler_origin_run_id=50247011571,
        source_superset_files=len(preflight['complete_source_superset']),
        actual_declared_dependency_count=preflight['actual_declared_dependency_count'],
        phases=[],started_monotonic=time.monotonic(),host_observation=dict(status='NOT_STARTED',attempts=0,returns=0,verified=0),
        optional_Linux_comparison=False,new_Linux_reference_calls=0,guest_executions=0,
        previous_desktop_reference105_state='UNKNOWN_UNCHANGED',
        runtime_qualified=False,default_waitid_qualified=False,default_x32_waitid_qualified=False,
        usercopy_qualified=False,fault_behavior_qualified=False,uid_authority_qualified=False,
        task_authority_qualified=False,full_linux_acceptance='HOLD')
    def save():
        report['elapsed_seconds']=time.monotonic()-report['started_monotonic']
        report['host_observation']=partial_host(report)
        write(OUTPUT/'report.json',report)
    save()
    allowed=sorted(os.sched_getaffinity(0));assert allowed
    cpu=allowed[0]
    def limits(seconds):
        def apply():
            os.nice(15);os.sched_setaffinity(0,{cpu})
            resource.setrlimit(resource.RLIMIT_AS,(2*1024**3,2*1024**3))
            resource.setrlimit(resource.RLIMIT_CPU,(seconds+30,seconds+35))
        return apply
    try:
        assert os.statvfs(OUTPUT.parent).f_bavail*os.statvfs(OUTPUT.parent).f_frsize>=250*1024**2
        for row in plan['executable_compilers']:
            assert identity(row['path'])==row
            Path(row['path']).chmod(0o555)
        report['resource_limits']=dict(cpu=cpu,cpu_count=1,address_space_bytes=2*1024**3,nice=15,
            wall_seconds_per_phase={p['label']:p['timeout_seconds'] for p in plan['phases']})
        for spec in plan['phases']:
            source_and_tools_unchanged(preflight)
            label=spec['label'];phase=dict(label=label,argv=spec['argv'],timeout_seconds=spec['timeout_seconds'],status='STARTING',pid=None)
            report['phases'].append(phase);save()
            execute_phase(spec,phase,commands,save,limits(spec['timeout_seconds']))
            print(json.dumps(dict(label=label,status=phase['status'],returncode=phase['returncode'],
                elapsed_seconds=phase['elapsed_seconds'],host_observation=report['host_observation']),sort_keys=True),flush=True)
            assert phase['status']=='PASS',(label,phase)
            source_and_tools_unchanged(preflight)
        built=json.loads((OUTPUT/'native/report.json').read_bytes())
        prepared=json.loads((OUTPUT/'prepared/report.json').read_bytes())
        host=json.loads((OUTPUT/'host/report.json').read_bytes())
        native_saved=json.loads((commands/'native-verify.stdout').read_bytes())
        replay=json.loads((commands/'saved.stdout').read_bytes())
        assert built['status']=='COMPILED' and prepared['status']=='PREPARED' and host['status']=='PASS'
        assert built['binding']==prepared['source_binding']==host['source_binding']==preflight['source_binding']
        assert host['native_report']['sha256']==identity(OUTPUT/'native/report.json')['sha256']
        assert host['original_graph']==built['graph'] and host['original_native_stack']==built['stack']
        assert host['original_native_text_binding']==built['native_text_binding']
        for result in (prepared,built,host):
            assert set(result['source_inputs'])==set(preflight['declared_sources'])
            for name,row in result['source_inputs'].items():
                expected=preflight['declared_sources'][name]
                assert {k:expected[k] for k in ('path','bytes','sha256')}==row,name
            assert result['runtime_qualified'] is result['default_waitid_qualified'] is result['default_x32_waitid_qualified'] is False
            assert result['usercopy_qualified'] is result['fault_behavior_qualified'] is result['uid_authority_qualified'] is False
            assert result['guest_executions']==0 and result['full_linux_acceptance']=='HOLD'
        assert prepared['native_entry_attempts']==prepared['native_entry_returns']==prepared['compiler_invocations']==0
        assert prepared['planned_entries']==1400 and prepared['planned_categories']=={'model':1376,'source-control':24}
        assert host['native_entry_attempts']==host['native_entry_returns']==host['verified_entries']==1400
        assert host['attempted_categories']==host['returned_categories']==host['verified_categories']=={'model':1376,'source-control':24}
        assert host['compiled_source_controls']==host['rejected_source_controls']==24
        assert host['completed_control_compiler_invocations']==48
        assert host['actual_root_reuses']==480 and host['retained_root_allocations']==3720
        assert host['external_saved_comparison'] is None and prepared['external_saved_comparison'] is None
        assert host['normal_linux_saved_comparison_qualified'] is False
        assert replay==host['complete_readback'] and replay['status']=='SAVED_FORMATTER_OBSERVATIONS_VERIFIED'
        for name,value in dict(complete_entries=1400,baseline_entries=1376,source_control_entries=24,
            saved_linux_formatter_entries=0,actual_root_reuses=480,destination_root_reuses_without_host_reset=160,
            explicit_read_input_refreshes=320,distinct_allocations=3720,complete_payload_bytes=537600,
            complete_guard_bytes=537600,complete_before_and_after_payload_bytes=1075200,
            formatter_entries_added=0,compiler_invocations_added=0,original_step_entries_added=0,
            linux_wait_syscalls_added=0,guest_executions=0).items():assert replay[name]==value,name
        gate=built['graph']['prelink']
        assert (gate['objects'],gate['records'],gate['relocations'],gate['object_capacity'],gate['code'])==(1,1,0,24,0)
        assert (built['native_object_count'],built['external_provider_count'],built['ordinary_export_count'])==(1,0,1)
        assert built['caller']['empty_PATH_identical_compiles']==2
        assert built['native_text_binding']['metadata']['bytes']==352
        assert built['native_text_binding']['complete_text_unchanged'] is True
        assert built['native_text_binding']['relocations']==[]
        stack=built['stack'];assert len(stack['exports'])==1
        export=stack['exports']['native_task_waitid_siginfo_normal']
        assert 0<3*(export['export_stack_bytes']+8)+4096==stack['required_stack_bytes']<=stack['fixed_stack_bytes']==65536
        assert native_saved['status']=='COMPILED' and native_saved['required_stack_bytes']==stack['required_stack_bytes']
        source_and_tools_unchanged(preflight)
        for row in plan['original_compiler_files']:assert identity(row['path'])==row
        report.update(status='NATIVE_FORMATTER_HOST_AND_SAVED_PASS',
            native_report=identity(OUTPUT/'native/report.json'),host_report=identity(OUTPUT/'host/report.json'),
            prepared_report=identity(OUTPUT/'prepared/report.json'),complete_readback=replay,
            native_objects=1,ABI_records=1,external_relocations=0,ordinary_exports=1,metadata_bytes=352,
            actual_required_stack_bytes=stack['required_stack_bytes'],production_identical_compiles=2,
            completed_control_compiler_invocations=48,admission_tool_compile_counts_excluded=True,
            all_frozen_source_and_tool_bytes_unchanged=True,original_compiler_report_not_rewritten=True)
    except BaseException as error:
        report.update(status='FAIL',error=repr(error),traceback=traceback.format_exc())
    finally:
        final_persisted=False
        try:save();final_persisted=True
        except BaseException as error:
            report.update(status='EVIDENCE_WRITE_FAILURE',final_report_error=repr(error))
    print(json.dumps(dict(status=report['status'],report=identity(OUTPUT/'report.json') if final_persisted else None,
        final_report_persisted=final_persisted,
        elapsed_seconds=report['elapsed_seconds'],host_observation=report['host_observation'],
        full_linux_acceptance='HOLD'),sort_keys=True),flush=True)
    return 0 if report['status']=='NATIVE_FORMATTER_HOST_AND_SAVED_PASS' else 1

if __name__=='__main__':raise SystemExit(run())
