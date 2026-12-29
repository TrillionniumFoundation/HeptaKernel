#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Run the unchanged boot-stack controls against an explicit current103 image."""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import sys
import tempfile
if sys.flags.optimize or not __debug__:
    raise SystemExit('Current103 boot-stack controls require assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import test_disk_init_boot_stack as original
import author_disk_init_path_stat_root_current_boot_stack_v2 as revision
import disk_init_path_stat_root_current_runtime_support as view_owner
common=view_owner.common
require,same,integer=common.require,common.same,common.integer
read_json,identity,read_receipt=common.read_json,common.file_identity,common.read_receipt
read_argv=revision.read_argv
SCHEMA='heptakernel.path-stat-root-current-boot-stack-controls.v2'
REPLAY_SCHEMA='heptakernel.path-stat-root-current-boot-stack-replay.v2'
ORIGINAL=ROOT/'tests/test_disk_init_boot_stack.py'
ORIGINAL_BYTES=17006
ORIGINAL_SHA256='84ead6c52edc48ccfa2c3457051d811ce39f3d8a0ad54efbf8285827109bab6b'
TEST=ROOT/'tests/test_disk_init_path_stat_root_current_boot_stack_v2_support.py'
FALSE_FLAGS=('runtime_qualified','default_runtime_integrated','full_rewrite_complete')
ZERO_COUNTS=('hia_compiler_invocations','native_owner_calls','guest_executions','altered_image_executions')
sha=lambda data:hashlib.sha256(data).hexdigest()


def write_json(path,value):
    Path(path).write_text(json.dumps(value,indent=2,sort_keys=True)+'\n')


def check_original():
    revision.check()
    raw=ORIGINAL.read_bytes()
    require(len(raw)==ORIGINAL_BYTES and sha(raw)==ORIGINAL_SHA256,
            'Complete original boot-stack control source differs')
    require(Path(original.__file__).resolve()==ORIGINAL,'Unexpected original control module')
    return identity(ORIGINAL)


def prerequisites(image_path,transport_path):
    check_original()
    image_path=Path(image_path).resolve();raw=image_path.read_bytes();image=read_json(raw)
    require(image.get('schema')==view_owner.IMAGE_SCHEMA and image.get('status')=='LINKED',
            'Expected an explicit current103 image')
    image_receipt=common.receipt(image_path,raw)
    _,transport=view_owner._owners()
    proof,proof_receipt=transport.verify(Path(transport_path).resolve())
    same(proof['image_report'],image_receipt,'Transport belongs to another candidate')
    require(image_path.read_bytes()==raw,'Candidate changed during boot-stack preflight')
    view=view_owner.observer_view(image,proof)
    return dict(image=image,proof=proof,view=view,image_report=image_receipt,transport_report=proof_receipt)


def source_records(inputs):
    rows=view_owner.source_records(inputs['image'],inputs['proof'])
    for path in (Path(__file__).resolve(),TEST,ORIGINAL,*revision.source_paths()):
        require(path.is_relative_to(ROOT) and not path.is_symlink(),'Invalid control source path')
        name=str(path.relative_to(ROOT));row=identity(path)
        require(name not in rows or rows[name]==row,'Control source receipt collides')
        rows[name]=row
    return dict(sorted(rows.items()))


def tool_records():
    result={'python':identity(Path(sys.executable).resolve())}
    for name in ('as','objdump'):
        path=shutil.which(name);require(path is not None,'Missing control tool: '+name)
        result[name]=identity(Path(path).resolve())
    return result


def check_child(child):
    require(child.get('schema')=='heptakernel.disk-init-boot-stack-controls.v1' and
            child.get('status')=='PASS','Original boot-stack cohort did not complete')
    require(child.get('runtime_qualified') is False and child.get('full_linux_acceptance')=='HOLD',
            'Original boot controls have unexpected scope')
    integer(child.get('qemu_boots'),0,'original QEMU boots')
    integer(child.get('rejection_controls'),48,'complete original refusal inventory')
    require(len(child['positive_controls'])==5 and
            len(child['assembled_rejection_controls'])==37 and
            len(child['changed_image_controls'])==11,'Original control groups differ')
    require(child.get('all_inputs_reread') is True,'Original input readback missing')
    integer(child.get('evaluated_stack_bytes'),65536,'original boot reservation')
    require(child['required_stack_bytes']==3*child['maximum_stack_bytes']+4096 and
            child['required_stack_bytes']<=65536,'Original boot margin differs')


def artifact_records(directory):
    directory=Path(directory).resolve();rows={}
    for path in sorted(directory.rglob('*')):
        require(not path.is_symlink(),'Symlink in retained control artifacts')
        if path.is_file():rows[str(path.relative_to(directory))]=identity(path)
        else:require(path.is_dir(),'Unsupported control artifact')
    require('report.json' in rows and 'image-proof.json' in rows,'Missing complete control output')
    return rows


def canonical_artifacts(directory):
    """Normalize only output paths and their checked JSON receipt dependencies.

    Every binary byte and JSON value is retained. External inputs stay verbatim.
    Internal receipt hashes are checked against the original file bytes first.
    """
    directory=Path(directory).resolve();records=artifact_records(directory)
    cache={};active=set()
    def normal_string(value):
        prefix=str(directory)+'/'
        if value==str(directory):return '$CONTROL_ROOT'
        return '$CONTROL_ROOT/'+value[len(prefix):] if value.startswith(prefix) else value
    def normal(value):
        if isinstance(value,str):return normal_string(value)
        if isinstance(value,list):return [normal(item) for item in value]
        if isinstance(value,dict):
            result={normal_string(key):normal(item) for key,item in value.items()}
            require(len(result)==len(value),'Normalized JSON keys collide')
            if {'path','bytes','sha256'}<=set(value) and isinstance(value['path'],str):
                path=Path(value['path'])
                if path.is_absolute() and path.resolve().is_relative_to(directory):
                    require(str(path)==str(path.resolve()) and not path.is_symlink(),
                            'Noncanonical internal artifact reference')
                    name=str(path.relative_to(directory));require(name in records,'Unlisted internal artifact')
                    before=path.read_bytes()
                    require(type(value['bytes']) is int and value['bytes']==len(before) and
                            value['sha256']==sha(before),'Stale internal artifact receipt')
                    data=canonical(name)
                    result.update(path='$CONTROL_ROOT/'+name,bytes=len(data),sha256=sha(data))
            return result
        require(value is None or type(value) in (bool,int,float),'Unsupported JSON value')
        return value
    def canonical(name):
        if name in cache:return cache[name]
        require(name not in active,'Recursive artifact receipt')
        active.add(name);path=directory/name;raw=path.read_bytes()
        require(identity(path)==records[name],'Control artifact changed while normalizing')
        if path.suffix=='.json':
            value=read_argv(raw) if name.endswith('/command.json') else read_json(raw)
            raw=json.dumps(normal(value),sort_keys=True,separators=(',',':'),ensure_ascii=False).encode()
        cache[name]=raw;active.remove(name);return raw
    result={name:dict(bytes=len(data),sha256=sha(data))
            for name in records for data in (canonical(name),)}
    require(artifact_records(directory)==records,'Control artifacts changed during comparison')
    return result


def validate_sources(report,output):
    for name,row in report['source_inputs'].items():
        path=ROOT/name;require(path.resolve().is_relative_to(ROOT),'Control source escapes repository')
        same(identity(path),row,'Control source changed: '+name)
        require((output/'inputs/source'/name).read_bytes()==path.read_bytes(),'Source snapshot changed: '+name)
    same(tool_records(),report['tools'],'Control tools changed')


def envelope(report,path):
    require(report.get('schema')==SCHEMA and report.get('status')=='PASS','Expected completed current103 boot controls')
    output=Path(report['output'])
    require(output.is_absolute() and str(output.resolve())==str(output) and
            Path(path).resolve()==output/'report.json','Control report location differs')
    for name in FALSE_FLAGS:require(report.get(name) is False,'Unsupported control claim: '+name)
    for name in ZERO_COUNTS:integer(report.get(name),0,name)
    integer(report.get('original_rejection_controls'),48,'original refusal count')
    integer(report.get('assembler_invocations'),42,'assembler control count')
    require(report.get('complete_current_image_and_transport_verified') is True and
            report.get('original_control_started') is True and
            report.get('original_control_source_unchanged') is True and
            report.get('all_inputs_reread') is True and report.get('full_linux_acceptance')=='HOLD',
            'Missing complete control scope')
    return output


def build(image_path,transport_path,output):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    report=dict(schema=SCHEMA,status='FAIL',output=str(output),validator=identity(__file__),
                full_linux_acceptance='HOLD',**dict.fromkeys(FALSE_FLAGS,False),**dict.fromkeys(ZERO_COUNTS,0),
                original_rejection_controls=0,assembler_invocations=0,original_control_started=False,
                complete_current_image_and_transport_verified=False,original_control_source_unchanged=False,
                all_inputs_reread=False)
    try:
        inputs=prerequisites(image_path,transport_path)
        report.update(image_report=inputs['image_report'],transport_report=inputs['transport_report'],
                      original_control_source=check_original(),source_inputs=source_records(inputs),tools=tool_records())
        snapshots=output/'inputs';snapshots.mkdir()
        for name,key in (('image-report.json','image_report'),('transport-report.json','transport_report')):
            (snapshots/name).write_bytes(read_receipt(inputs[key]))
        for name,row in report['source_inputs'].items():
            path=snapshots/'source'/name;path.parent.mkdir(parents=True,exist_ok=True)
            raw=read_receipt(row);path.write_bytes(raw)
        view_path=snapshots/'observer-view.json';write_json(view_path,inputs['view'])
        report['observer_view']=identity(view_path)
        report['complete_current_image_and_transport_verified']=True
        report.update(original_control_started=True,assembler_invocations=None)
        write_json(output/'report.json',report)
        child=original.run_controls(view_path,output/'controls');check_child(child)
        report['child_report']=identity(output/'controls/report.json')
        same(read_json(read_receipt(report['child_report'])),child,'Original child report changed')
        report['original_rejection_controls']=child['rejection_controls']
        records=artifact_records(output/'controls')
        commands=[name for name in records if name.endswith('/command.json')]
        require(len(commands)==42,'Original assembler command inventory differs')
        for name in commands:
            argv=read_argv((output/'controls'/name).read_bytes())
            require(len(argv)==5 and argv[:2]==[report['tools']['as']['path'],'--64'] and argv[2]=='-o',
                    'Original assembler command differs')
            require(Path(argv[3]).parent==Path(argv[4]).parent==output/'controls'/Path(name).parent,
                    'Assembler command escaped its own fixture')
        report['assembler_invocations']=42
        write_json(output/'control-artifacts.json',records);report['artifact_manifest']=identity(output/'control-artifacts.json')
        normalized=canonical_artifacts(output/'controls')
        write_json(output/'canonical-controls.json',normalized);report['canonical_manifest']=identity(output/'canonical-controls.json')
        after=prerequisites(image_path,transport_path)
        for key in ('image_report','transport_report','view'):same(after[key],inputs[key],'Current input changed: '+key)
        same(source_records(after),report['source_inputs'],'Control source inventory changed')
        validate_sources(report,output)
        same(identity(view_path),report['observer_view'],'Observer view changed')
        same(read_json(view_path.read_bytes()),inputs['view'],'Observer view is not the verified candidate')
        for name,key in (('image-report.json','image_report'),('transport-report.json','transport_report')):
            require((snapshots/name).read_bytes()==read_receipt(report[key]),'Original report snapshot changed')
        same(artifact_records(output/'controls'),records,'Original control artifacts changed')
        report.update(status='PASS',original_control_source_unchanged=True,all_inputs_reread=True)
    except BaseException as error:
        report['error']=repr(error);raise
    finally:
        if report['status']!='PASS' and report['original_control_started']:
            report['completed_assembler_commands']=len(list((output/'controls').rglob('command.json')))
        write_json(output/'report.json',report)
    return report


def verify(path):
    path=Path(path).resolve();raw=path.read_bytes();report=read_json(raw);output=envelope(report,path)
    same(identity(__file__),report['validator'],'Control validator changed')
    same(check_original(),report['original_control_source'],'Original control cohort changed')
    inputs=prerequisites(report['image_report']['path'],report['transport_report']['path'])
    for key in ('image_report','transport_report'):same(inputs[key],report[key],'Candidate receipt changed')
    same(source_records(inputs),report['source_inputs'],'Complete control source inventory changed')
    validate_sources(report,output)
    view_path=output/'inputs/observer-view.json'
    require(report['observer_view']['path']==str(view_path),'Saved observer location differs')
    same(identity(view_path),report['observer_view'],'Saved observer changed')
    same(read_json(view_path.read_bytes()),inputs['view'],'Saved observer is not the complete current view')
    for name,key in (('image-report.json','image_report'),('transport-report.json','transport_report')):
        require((output/'inputs'/name).read_bytes()==read_receipt(report[key]),'Saved prerequisite snapshot differs')
    require(report['child_report']['path']==str(output/'controls/report.json'),'Child report location differs')
    child=read_json(read_receipt(report['child_report']));check_child(child)
    require(report['artifact_manifest']['path']==str(output/'control-artifacts.json') and
            report['canonical_manifest']['path']==str(output/'canonical-controls.json'),'Control manifest location differs')
    artifacts=read_json(read_receipt(report['artifact_manifest']))
    same(artifact_records(output/'controls'),artifacts,'Retained control output changed')
    wanted=read_json(read_receipt(report['canonical_manifest']))
    same(canonical_artifacts(output/'controls'),wanted,'Retained normalized controls changed')
    with tempfile.TemporaryDirectory(prefix='heptakernel-current103-boot-replay-') as temporary:
        replay_output=Path(temporary)/'controls'
        replay=original.run_controls(view_path,replay_output);check_child(replay)
        same(canonical_artifacts(replay_output),wanted,'Reexecuted original boot controls differ')
    after=prerequisites(report['image_report']['path'],report['transport_report']['path'])
    for key in ('image_report','transport_report','view'):same(after[key],inputs[key],'Candidate changed during replay')
    validate_sources(report,output)
    require(path.read_bytes()==raw,'Saved control report changed')
    same(artifact_records(output/'controls'),artifacts,'Saved control artifacts changed')
    return dict(schema=REPLAY_SCHEMA,status='PASS',report=common.receipt(path,raw),
        replayed_original_refusals=48,replayed_original_positives=5,
        assembler_invocations=42,hia_compiler_invocations=0,native_owner_calls=0,guest_executions=0,
        altered_image_executions=0,original_cohort_reexecuted=True,
        complete_artifact_comparison=True,saved_outputs_unchanged=True,
        runtime_qualified=False,full_linux_acceptance='HOLD')


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--image-report',type=Path)
    parser.add_argument('--transport-report',type=Path)
    parser.add_argument('--output',type=Path)
    parser.add_argument('--verify-only',type=Path)
    args=parser.parse_args(argv)
    if args.verify_only is not None:
        if any(value is not None for value in (args.image_report,args.transport_report,args.output)):
            parser.error('--verify-only cannot select or execute another candidate')
        result=verify(args.verify_only)
    else:
        if any(value is None for value in (args.image_report,args.transport_report,args.output)):
            parser.error('Supply --image-report, --transport-report and fresh --output')
        built=build(args.image_report,args.transport_report,args.output)
        result={key:built[key] for key in ('schema','status','output','original_rejection_controls',
            'assembler_invocations','hia_compiler_invocations','native_owner_calls','guest_executions')}
    print(json.dumps(result,sort_keys=True))


if __name__=='__main__':main()

