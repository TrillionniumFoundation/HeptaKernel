#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Run the original resource refusal catalog on the admitted runtime102."""
import argparse
import json
import os
from pathlib import Path
import sys
import tempfile
import time
if sys.flags.optimize or not __debug__:
    raise SystemExit('Resource binding checks require assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import disk_init_fault_controls_resource_support as support
require,identity,read=support.require,support.identity,support.read


def verify(report_path):
    report_path=Path(report_path).resolve(strict=True)
    report=support.roles.strict_json(report_path.read_bytes())
    require(report['schema']==support.SCHEMA and report['status']=='PASS' and
        report['selected_target']==support.TARGET and report['full_linux_acceptance']=='HOLD' and
        all(type(report[k]) is int and report[k]==n for k,n in
            (('candidate_image_objects',102),('preserved_component_graph_objects',101),
             ('literal_refusals',15),('receipt_refusals',6),('native_executions',0),
             ('guest_executions',0),('compiler_executions',0))) and
        report['derived_observer_main_executed'] is True and
        all(report[k] is False for k in ('runtime_qualified','default_profile_changed',
            'full_runtime_consumer_matrix_qualified','original_consumer_main_executed',
            'original_make_executed','validator_functions_replaced','historical_reports_rewritten')),
        'Resource campaign scope differs')
    selected=support.select(report['runtime_report']['path'])
    require(report['selection']==selected['binding'] and
        report['runtime_image']==selected['built']['executable']['image'] and
        report['original_target_recipe']==selected['recipe'] and report['workflow']==selected['workflow'] and
        report['observer_view_sha256']==support.hashlib.sha256(selected['view_bytes'].encode()).hexdigest(),
        'Resource candidate selection or view changed')
    output=support.paths.admit_output(report['output'],selected['protected'])
    require(output==report_path.parent and str(output)==report['output'],'Resource report root differs')
    sources=support.sources(Path(__file__))
    require(sources==report['source_inputs'] and set(sources)==set(report['input_snapshots']),
        'Resource complete source closure differs')
    for index,(name,row) in enumerate(sources.items()):
        snapshot=report['input_snapshots'][name]
        require(snapshot['path']==str(output/'inputs'/('%04d-%s'%(index,Path(name).name))) and
                read(snapshot)==read(row),'Resource source snapshot changed')
    read(report['python'])
    require(report['python']==identity(sys.executable) and
        report['command']==[report['python']['path'],'-I','-S','-B',str(Path(__file__).resolve()),
            '--runtime-report',report['runtime_report']['path'],'--output',str(output)] and
        report['actual_command'][1:]==report['command'][1:] and
        str(Path(report['actual_command'][0]).resolve())==report['python']['path'] and
        type(report['pid']) is int and report['pid']>0 and
        set(report['environment'])=={'PATH','TMPDIR'} and
        all(type(v) is str for v in report['environment'].values()) and
        Path(report['environment']['TMPDIR']).is_absolute() and
        all(type(report[k]) is int for k in ('started_monotonic_ns','finished_monotonic_ns')) and
        selected['built']['image_frozen_monotonic_ns']<report['started_monotonic_ns']<report['finished_monotonic_ns'],
        'Resource producer command, environment, tool or chronology differs')
    require(report['artifacts']==support.native.census(output,('report.json',)),
        'Resource artifact inventory changed')
    saved=report['result']
    require(saved['generated_source']==identity(output/'observer.py'),'Resource generated path changed')
    with tempfile.TemporaryDirectory(prefix='resource102-replay-',dir=output.parent) as temporary:
        fresh_root=Path(temporary)/'controls'
        actual=support.execute(fresh_root,saved['generated_source']['path'])
        replay=support.compare_replay(output/'controls',fresh_root)
        actual['report']=identity(output/'controls'/'report.json')
        require(support.canonical(actual)==support.canonical(saved),'Resource complete result envelope changed')
    require(support.sources(Path(__file__))==sources and
        support.native.census(output,('report.json',))==report['artifacts'],
        'Resource readback changed original inputs or evidence')
    return dict(status='PASS',full_linux_acceptance='HOLD',**{k:v for k,v in replay.items() if k!='status'})


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__,allow_abbrev=False)
    for name in ('runtime-report','output','verify-report'):parser.add_argument('--'+name,type=Path)
    args=parser.parse_args(argv)
    if args.verify_report:
        require(not args.runtime_report and not args.output,'Conflicting resource readback arguments')
        print(json.dumps(verify(args.verify_report),sort_keys=True));return
    require(args.runtime_report and args.output,'Runtime report and new output are required')
    selected=support.select(args.runtime_report)
    output=support.paths.admit_output(args.output,selected['protected'])
    output.mkdir(parents=True,exist_ok=False)
    python=identity(sys.executable)
    report=dict(schema=support.SCHEMA,status='FAIL',output=str(output),
        selected_target=support.TARGET,selection=selected['binding'],
        runtime_report=selected['binding']['runtime_report'],runtime_image=selected['built']['executable']['image'],
        original_target_recipe=selected['recipe'],workflow=selected['workflow'],
        observer_view_sha256=support.hashlib.sha256(selected['view_bytes'].encode()).hexdigest(),
        candidate_image_objects=102,preserved_component_graph_objects=101,
        literal_refusals=0,receipt_refusals=0,native_executions=0,guest_executions=0,compiler_executions=0,
        runtime_qualified=False,default_profile_changed=False,full_runtime_consumer_matrix_qualified=False,
        original_consumer_main_executed=False,original_make_executed=False,derived_observer_main_executed=True,
        validator_functions_replaced=False,historical_reports_rewritten=False,full_linux_acceptance='HOLD',
        python=python,pid=os.getpid(),actual_command=list(sys.orig_argv),
        command=[python['path'],'-I','-S','-B',str(Path(__file__).resolve()),
            '--runtime-report',selected['binding']['runtime_report']['path'],'--output',str(output)],
        environment=dict(PATH=os.environ['PATH'],TMPDIR=os.environ.get('TMPDIR','/tmp')))
    def save():selected['candidate'].write_json(output/'report.json',report)
    try:
        require(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode,
                'Resource producer requires -I -S -B')
        sources=support.sources(Path(__file__))
        report.update(source_inputs=sources,input_snapshots=selected['candidate'].save_inputs(output,sources),
                      started_monotonic_ns=time.monotonic_ns())
        code,_=support.derive((support.original_root()/support.ORIGINAL).read_bytes())
        generated=output/'observer.py';generated.write_bytes(code)
        save()
        report['result']=support.execute(output/'controls',generated)
        require(support.sources(Path(__file__))==sources,'Resource inputs changed during execution')
        report.update(status='PASS',literal_refusals=15,receipt_refusals=6,
            finished_monotonic_ns=time.monotonic_ns(),artifacts=support.native.census(output,('report.json',)))
    except BaseException as error:
        report.update(status='FAIL',error=repr(error),artifacts=support.native.census(output,('report.json',)))
        raise
    finally:save()
    print(json.dumps({k:report[k] for k in ('status','literal_refusals','receipt_refusals',
        'native_executions','guest_executions','full_linux_acceptance')},sort_keys=True))


if __name__=='__main__':main()
