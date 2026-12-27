#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Run both complete original layout/stack mains and replay their saved roots."""
import argparse
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import time

if sys.flags.optimize or not __debug__:
    raise SystemExit('Layout/stack evidence requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import disk_init_fault_controls_layout_stack_support as support
import disk_init_fault_controls_matrix_support as roles
import disk_init_fault_controls_native_support as native

SCHEMA='heptakernel.disk-init-fault-controls-layout-stack.v1'
require=roles.require


def verify(value):
    report=roles.strict_json(Path(value).read_bytes()) if isinstance(value,(str,Path)) else value
    require(report['schema']==SCHEMA and report['status']=='PASS' and report['full_linux_acceptance']=='HOLD' and
        all(type(report[k]) is int for k in ('candidate_native_objects','actual_native_calls','actual_hia_compiler_executions',
            'ordinary_linker_executions','guest_executions')) and
        (report['candidate_native_objects'],report['actual_native_calls'],report['actual_hia_compiler_executions'],
            report['ordinary_linker_executions'],report['guest_executions'])==(102,91,12,6,0) and
        report['failed_launches'] is None and all(report[k] is False for k in ('runtime_qualified','default_profile_changed',
            'full_runtime_consumer_matrix_qualified','validator_functions_replaced','guest_credit_transferred','original_make_executed')),
        'Layout/stack campaign scope differs')
    candidate,matrix,built,observers,selected=support.select(report['runtime_report']['path'])
    require(report['selection']==selected and report['runtime_report']==selected['boot_selection']['runtime_selection']['runtime_report'] and
        report['runtime_image']==built['executable']['image'],'Selected image or original graphs changed')
    sources=support.source_inputs(candidate,matrix,built,Path(__file__),selected)
    require(report['source_inputs']==sources and set(report['input_snapshots'])==set(sources),'Source inventory changed')
    output=Path(report['output'])
    require(output.is_absolute() and output.resolve()==output,'Noncanonical evidence root')
    support.boot.admit_output(output,selected['protected_output_roots'])
    for index,(name,row) in enumerate(sources.items()):
        snapshot=report['input_snapshots'][name]
        require(snapshot['path']==str(output/'inputs'/('%04d-%s'%(index,Path(name).name))) and
            roles.read_receipt(row)==roles.read_receipt(snapshot),'Source snapshot or path role changed')
    require(set(report['tools'])=={'python','ld'},'Tool inventory differs')
    for row in report['tools'].values():roles.read_receipt(row)
    require(type(report['timeout_seconds']) is int and 0<report['timeout_seconds']<=3600 and
        type(report['inputs_frozen_monotonic_ns']) is int and
        built['image_frozen_monotonic_ns']<report['inputs_frozen_monotonic_ns'],'Input freeze ordering differs')
    require(set(report['launches'])==set(report['observations'])=={r[0] for r in support.CONSUMERS},'Original main inventory differs')
    for row in support.CONSUMERS:
        kind,target,*_=row; launch=report['launches'][kind]; directory=output/target
        require(all(type(launch[k]) is int for k in ('returncode','started_monotonic_ns','finished_monotonic_ns')) and
            launch['returncode']==0 and launch['timed_out'] is False and launch['automatic_retry'] is False and
            launch['cwd']==selected['original_root'] and launch['command']==support.command(row,selected,report['tools']['python']['path'],directory) and
            launch['timeout_seconds']==report['timeout_seconds'] and
            report['inputs_frozen_monotonic_ns']<launch['started_monotonic_ns']<launch['finished_monotonic_ns'] and
            set(launch['environment'])=={'PATH','TMPDIR'} and all(type(v) is str for v in launch['environment'].values()) and
            Path(launch['environment']['TMPDIR']).is_absolute() and
            str(Path(shutil.which('ld',path=launch['environment']['PATH'])).resolve())==report['tools']['ld']['path'],
            'Original launch identity or environment differs')
        for stream in ('stdout','stderr'):
            require(launch[stream]['path']==str(output/(target+'.'+stream)),'Original process log role differs')
            roles.read_receipt(launch[stream])
        observed=support.check_original(row,observers[kind],directory,selected)
        require(report['observations'][kind]==observed,'Original payload readback changed')
        support.process_result(launch,observed['original_terminal_summary'])
    require(report['artifact_files']==native.census(output,('report.json',)) and
        support.source_inputs(candidate,matrix,built,Path(__file__),selected)==sources,
        'Inputs or complete output inventory changed during readback')
    return dict(status='PASS',original_main_calls_reread=91,complete_payload_calls_replayed=85,
        complete_payload_bytes_replayed=sum(r['payload_semantic_replay']['complete_payload_bytes_replayed'] for r in report['observations'].values()),
        compiled_control_output_hashes_replayed=6,saved_canary_bytes=0,new_native_calls=0,
        new_hia_compiler_executions=0,new_linker_executions=0,new_guest_executions=0,full_linux_acceptance='HOLD')


def execute_originals(report,output,save):
    children=[]
    try:
        for row in support.CONSUMERS:
            kind,target,*_=row; launch=report['launches'][kind]
            stdout,stderr=(output/(target+'.'+name) for name in ('stdout','stderr'))
            with stdout.open('xb') as out,stderr.open('xb') as err:
                launch['started_monotonic_ns']=time.monotonic_ns()
                child=subprocess.Popen(launch['command'],cwd=launch['cwd'],env=launch['environment'],
                    stdout=out,stderr=err,start_new_session=True)
            launch['pid']=child.pid;children.append((child,launch,stdout,stderr));save()
        for child,launch,_,_ in children:
            remaining=launch['timeout_seconds']-(time.monotonic_ns()-launch['started_monotonic_ns'])/1e9
            try:launch['returncode']=child.wait(timeout=max(0,remaining))
            except subprocess.TimeoutExpired:
                launch['timed_out']=True;raise
            launch['finished_monotonic_ns']=time.monotonic_ns()
            require(launch['returncode']==0,'Original layout/stack main failed')
    finally:
        for child,launch,stdout,stderr in children:
            if child.poll() is None:
                try:os.killpg(child.pid,signal.SIGKILL)
                except ProcessLookupError:pass
                child.wait()
            launch['returncode']=child.returncode
            launch.setdefault('finished_monotonic_ns',time.monotonic_ns())
            launch.update(stdout=roles.identity(stdout),stderr=roles.identity(stderr))
        save()


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__,allow_abbrev=False)
    for name in ('runtime-report','output','verify-report'):parser.add_argument('--'+name,type=Path)
    parser.add_argument('--timeout',type=int,default=1800)
    args=parser.parse_args(argv)
    if args.verify_report:
        require(not args.runtime_report and not args.output and args.timeout==1800,'Readback arguments conflict')
        print(json.dumps(verify(args.verify_report),sort_keys=True));return
    require(args.runtime_report and args.output and 0<args.timeout<=3600,'Missing original-main execution inputs')
    candidate,matrix,built,observers,selected=support.select(args.runtime_report)
    output=support.boot.admit_output(args.output,selected['protected_output_roots']);output.mkdir(parents=True,exist_ok=False)
    report=dict(schema=SCHEMA,status='FAIL',output=str(output),selection=selected,
        runtime_report=selected['boot_selection']['runtime_selection']['runtime_report'],runtime_image=built['executable']['image'],
        candidate_native_objects=102,runtime_qualified=False,default_profile_changed=False,full_runtime_consumer_matrix_qualified=False,
        validator_functions_replaced=False,guest_credit_transferred=False,original_make_executed=False,guest_executions=0,
        full_linux_acceptance='HOLD',timeout_seconds=args.timeout,launches={},failed_launches={})
    def save():candidate.write_json(output/'report.json',report)
    try:
        sources=support.source_inputs(candidate,matrix,built,Path(__file__),selected)
        report.update(source_inputs=sources,input_snapshots=candidate.save_inputs(output,sources),
            tools={'python':roles.identity(sys.executable),'ld':roles.identity(shutil.which('ld'))},inputs_frozen_monotonic_ns=time.monotonic_ns())
        environment=dict(PATH=os.environ['PATH'],TMPDIR=os.environ.get('TMPDIR','/tmp'))
        for row in support.CONSUMERS:
            report['launches'][row[0]]=dict(command=support.command(row,selected,report['tools']['python']['path'],output/row[1]),
                cwd=selected['original_root'],environment=environment,timeout_seconds=args.timeout,timed_out=False,automatic_retry=False)
        report['failed_launches']=report['launches'];save()
        execute_originals(report,output,save)
        observations={row[0]:support.check_original(row,observers[row[0]],output/row[1],selected) for row in support.CONSUMERS}
        for kind,observed in observations.items():support.process_result(report['launches'][kind],observed['original_terminal_summary'])
        report.update(status='PASS',failed_launches=None,observations=observations,
            actual_native_calls=sum(r['original_main_native_calls'] for r in observations.values()),
            actual_hia_compiler_executions=sum(r['actual_hia_compiler_executions'] for r in observations.values()),
            ordinary_linker_executions=sum(r['ordinary_linker_executions'] for r in observations.values()),
            artifact_files=native.census(output,('report.json',)))
        report['saved_readback']=verify(report)
    except BaseException as error:
        report.update(status='FAIL',error=repr(error),artifact_files=native.census(output,('report.json',)));raise
    finally:save()
    print(json.dumps({k:report[k] for k in ('status','actual_native_calls','actual_hia_compiler_executions',
        'ordinary_linker_executions','guest_executions','full_linux_acceptance')},sort_keys=True))


if __name__=='__main__':main()
