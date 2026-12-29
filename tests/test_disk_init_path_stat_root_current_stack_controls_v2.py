#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Execute and replay the complete current103 syscall or fault control cohort."""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import sys
import tempfile
from types import FunctionType
if sys.flags.optimize or not __debug__:
    raise SystemExit('Current103 stack controls require assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import author_disk_init_path_stat_root_current_controls as author
import author_disk_init_path_stat_root_current_stack_controls_v2 as revision
import test_disk_init_path_stat_root_current_boot_stack as comparison
import disk_init_path_stat_root_current_syscall_stack_controls as syscall_controls
import disk_init_path_stat_root_current_fault_stack_controls as fault_controls
common=comparison.common
require,same,integer=common.require,common.same,common.integer
identity,read_json,read_receipt=common.file_identity,common.read_json,common.read_receipt
SCHEMA='heptakernel.path-stat-root-current-stack-controls.v2'
REPLAY_SCHEMA='heptakernel.path-stat-root-current-stack-controls-replay.v2'
PROFILES={'syscall':dict(module=syscall_controls,count=57,reserve=262144),
          'fault':dict(module=fault_controls,count=40,reserve=16384)}
TEST=ROOT/'tests/test_disk_init_path_stat_root_current_stack_controls_v2_support.py'
ZERO_COUNTS=('hia_compiler_invocations','native_owner_calls','guest_executions','altered_image_executions')
FALSE_FLAGS=('runtime_qualified','default_runtime_integrated','full_rewrite_complete')
sha=lambda data:hashlib.sha256(data).hexdigest()

def write_json(path,value):
    Path(path).write_text(json.dumps(value,indent=2,sort_keys=True)+'\n')

def artifact_records(directory):
    directory=Path(directory).resolve();rows={}
    for path in sorted(directory.rglob('*')):
        require(not path.is_symlink(),'Symlink in control artifacts')
        if path.is_file():rows[str(path.relative_to(directory))]=identity(path)
        else:require(path.is_dir(),'Unsupported control artifact')
    require({'report.json','proof.json','artifacts.json'}<=set(rows),'Incomplete stack control output')
    return rows

# The complete previously reviewed comparison code keeps all binary bytes and
# JSON values. Only the required cohort artifact names differ here.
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
            value=revision.read_artifact_json(name,raw)
            raw=json.dumps(normal(value),sort_keys=True,separators=(',',':'),ensure_ascii=False).encode()
        cache[name]=raw;active.remove(name);return raw
    result={name:dict(bytes=len(data),sha256=sha(data))
            for name in records for data in (canonical(name),)}
    require(artifact_records(directory)==records,'Control artifacts changed during comparison')
    return result

def profile(kind):
    require(kind in PROFILES,'Unknown current103 stack control profile')
    value=PROFILES[kind]
    require(Path(value['module'].__file__).resolve()==author.OUTPUTS[kind],
            'Derived control module location differs')
    author.check()
    revision.check()
    return value

def own_sources():
    paths={Path(__file__).resolve(),TEST,Path(comparison.__file__).resolve(),
           *author.source_paths(),*revision.source_paths()}
    rows={}
    for path in paths:
        require(path.is_relative_to(ROOT) and path.is_file() and not path.is_symlink(),
                'Invalid stack consumer source')
        rows[str(path.relative_to(ROOT))]=identity(path)
    return dict(sorted(rows.items()))

def check_child(kind,child,directory):
    spec=profile(kind);directory=Path(directory).resolve()
    require(child.get('schema')=='heptakernel.path-stat-root-current-'+kind+'-stack-controls.v1' and
            child.get('status')=='PASS','Current103 stack control cohort did not complete')
    require(child.get('output')==str(directory),'Child output location differs')
    require(child.get('explicit_current103_prerequisites_verified') is True and
            child.get('all_inputs_reread') is True,'Complete current prerequisites are missing')
    require('original_runtime_verified' not in child and 'runtime_report' not in child,
            'Legacy runtime admission claim is not allowed')
    require(child.get('runtime_qualified') is False and child.get('full_linux_acceptance')=='HOLD',
            'Unexpected runtime promotion')
    integer(child.get('rejection_controls'),spec['count'],'complete refusal count')
    controls=child['controls']
    require(len(controls)==spec['count'] and len({r['name'] for r in controls})==spec['count'],
            'Control names differ')
    require(all(r['status']=='REJECT' and r['changed_images_executed']==0 for r in controls),
            'Incomplete or executed refusal control')
    integer(child.get('reserved_stack_bytes'),spec['reserve'],'unchanged stack reservation')
    require(child['required_stack_bytes']==3*child['maximum_stack_bytes']+4096<=spec['reserve'],
            'Original stack margin differs')
    same(child['control_source_derivation'],author.check(),'Derived control source changed')
    if kind=='syscall':
        integer(child.get('guest_executions'),0,'syscall control guests')
        integer(child.get('changed_images_executed'),0,'syscall altered-image executions')
        require(child.get('original_images_and_objects_unchanged') is True,
                'Original syscall input readback missing')
        require(child['actual_exit_kind']==child['expected_exit_kind']==syscall_controls.proof.KINDS[1] and
                child['actual_callback_kind']==child['expected_callback_kind']==syscall_controls.proof.CALLBACK_KINDS[1],
                'Unexpected syscall profile')
    else:
        integer(child.get('qemu_boots'),0,'fault control guests')
        integer(child.get('altered_image_executions'),0,'fault altered-image executions')
        require(child.get('original_images_unchanged') is True and
                child['capture_path_kind']==fault_controls.fault.CAPTURE_KINDS[1],
                'Unexpected fault profile')
    for field in ('image_report','transport_report'):read_receipt(child[field])
    same(read_json((directory/'report.json').read_bytes()),child,'Child report bytes differ')
    manifest_name='artifact_manifest' if kind=='syscall' else 'complete_artifact_manifest'
    require(child[manifest_name]['path']==str(directory/'artifacts.json'),'Child manifest location differs')
    records=read_json(read_receipt(child[manifest_name]))
    actual=artifact_records(directory)
    require(set(actual)==set(records)|{'artifacts.json','report.json'},'Child artifact inventory differs')
    for name,row in records.items():
        require(name in actual and str(Path(name))==name and not Path(name).is_absolute() and
                '..' not in Path(name).parts,'Unsafe child artifact name')
        same(actual[name],row,'Original child artifact differs')
    return child

def tool_records():
    result={'python':identity(Path(sys.executable).resolve())}
    path=shutil.which('objdump');require(path is not None,'Missing objdump')
    result['objdump']=identity(Path(path).resolve());return result

def check_source_records(rows):
    for name,row in rows.items():
        path=ROOT/name
        require(str(Path(name))==name and not Path(name).is_absolute() and '..' not in Path(name).parts and
                path.resolve().is_relative_to(ROOT) and not path.is_symlink(),'Invalid source record')
        same(identity(path),row,'Control source changed: '+name)

def build(kind,image_path,transport_path,output):
    spec=profile(kind);output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    report=dict(schema=SCHEMA,status='FAIL',profile=kind,output=str(output),validator=identity(__file__),
        **dict.fromkeys(FALSE_FLAGS,False),**dict.fromkeys(ZERO_COUNTS,0),
        full_linux_acceptance='HOLD',cohort_started=False,rejection_controls=0,
        complete_current_prerequisites_inside_cohort=False,all_inputs_reread=False)
    try:
        before=own_sources();tools=tool_records();derivation=author.check()
        initial=dict(image_report=identity(Path(image_path).resolve()),
                     transport_report=identity(Path(transport_path).resolve()))
        for field,row in initial.items():
            target=output/'inputs'/(field+'.json');target.parent.mkdir(parents=True,exist_ok=True)
            target.write_bytes(read_receipt(row))
        for name,row in before.items():
            target=output/'inputs/source'/name;target.parent.mkdir(parents=True,exist_ok=True)
            target.write_bytes(read_receipt(row))
        report.update(cohort_started=True,rejection_controls=None)
        write_json(output/'report.json',report)
        child=spec['module'].run_controls(image_path,transport_path,output/'controls')
        check_child(kind,child,output/'controls')
        for field,row in initial.items():
            same(child[field],row,'Control prerequisite changed before admission')
            require((output/'inputs'/(field+'.json')).read_bytes()==read_receipt(row),
                    'Control prerequisite snapshot differs')
        sources=dict(child['source_inputs'])
        for name,row in before.items():
            require(name not in sources or sources[name]==row,'Source identity collision')
            sources[name]=row
        check_source_records(sources)
        same(own_sources(),before,'Consumer source changed')
        same(tool_records(),tools,'Control tools changed')
        same(author.check(),derivation,'Control source derivation changed')
        artifacts=artifact_records(output/'controls');canonical=canonical_artifacts(output/'controls')
        write_json(output/'control-artifacts.json',artifacts)
        write_json(output/'canonical-controls.json',canonical)
        report.update(status='PASS',image_report=initial['image_report'],
            transport_report=initial['transport_report'],source_inputs=dict(sorted(sources.items())),
            consumer_sources=before,tools=tools,source_derivation=derivation,
            child_report=identity(output/'controls/report.json'),
            artifact_manifest=identity(output/'control-artifacts.json'),
            canonical_manifest=identity(output/'canonical-controls.json'),
            rejection_controls=spec['count'],reserved_stack_bytes=spec['reserve'],
            required_stack_bytes=child['required_stack_bytes'],maximum_stack_bytes=child['maximum_stack_bytes'],
            complete_current_prerequisites_inside_cohort=True,all_inputs_reread=True)
    except BaseException as error:
        report['error']=repr(error);raise
    finally:write_json(output/'report.json',report)
    return report

def envelope(report,path):
    require(report.get('schema')==SCHEMA and report.get('status')=='PASS','Expected completed current103 stack controls')
    spec=profile(report.get('profile'));output=Path(report['output'])
    require(output.is_absolute() and str(output.resolve())==str(output) and Path(path).resolve()==output/'report.json',
            'Stack report location differs')
    for key in FALSE_FLAGS:require(report.get(key) is False,'Unsupported qualification: '+key)
    for key in ZERO_COUNTS:integer(report.get(key),0,key)
    integer(report.get('rejection_controls'),spec['count'],'saved refusal count')
    integer(report.get('reserved_stack_bytes'),spec['reserve'],'saved stack reservation')
    require(report.get('cohort_started') is True and report.get('complete_current_prerequisites_inside_cohort') is True and
            report.get('all_inputs_reread') is True and report.get('full_linux_acceptance')=='HOLD',
            'Incomplete saved control scope')
    require(report['required_stack_bytes']==3*report['maximum_stack_bytes']+4096<=spec['reserve'],
            'Saved stack margin differs')
    return spec,output

def verify(path):
    path=Path(path).resolve();raw=path.read_bytes();report=read_json(raw)
    spec,output=envelope(report,path);kind=report['profile']
    same(identity(__file__),report['validator'],'Consumer changed')
    same(author.check(),report['source_derivation'],'Derived source changed')
    same(own_sources(),report['consumer_sources'],'Consumer source closure changed')
    check_source_records(report['source_inputs']);same(tool_records(),report['tools'],'Control tools changed')
    for name,row in report['consumer_sources'].items():
        require((output/'inputs/source'/name).read_bytes()==read_receipt(row),'Consumer source snapshot differs')
    for field in ('image_report','transport_report'):
        require((output/'inputs'/(field+'.json')).read_bytes()==read_receipt(report[field]),
                'Saved prerequisite snapshot differs')
    require(report['child_report']['path']==str(output/'controls/report.json'),'Child report path differs')
    child=read_json(read_receipt(report['child_report']));check_child(kind,child,output/'controls')
    for field in ('image_report','transport_report'):same(child[field],report[field],'Saved child prerequisite differs')
    combined=dict(child['source_inputs'])
    for name,row in report['consumer_sources'].items():
        require(name not in combined or combined[name]==row,'Saved source identity collision')
        combined[name]=row
    same(dict(sorted(combined.items())),report['source_inputs'],'Saved complete source closure differs')
    for field,name in (('artifact_manifest','control-artifacts.json'),('canonical_manifest','canonical-controls.json')):
        require(report[field]['path']==str(output/name),'Saved manifest location differs')
    artifacts=read_json(read_receipt(report['artifact_manifest']))
    wanted=read_json(read_receipt(report['canonical_manifest']))
    same(artifact_records(output/'controls'),artifacts,'Saved artifacts changed')
    same(canonical_artifacts(output/'controls'),wanted,'Saved canonical controls changed')
    with tempfile.TemporaryDirectory(prefix='heptakernel-current103-'+kind+'-replay-') as temporary:
        replay_output=Path(temporary)/'controls'
        replay=spec['module'].run_controls(report['image_report']['path'],report['transport_report']['path'],replay_output)
        check_child(kind,replay,replay_output)
        same(canonical_artifacts(replay_output),wanted,'Reexecuted original controls differ')
    check_source_records(report['source_inputs']);same(own_sources(),report['consumer_sources'],'Consumer changed during replay')
    same(tool_records(),report['tools'],'Tools changed during replay')
    for field in ('image_report','transport_report'):read_receipt(report[field])
    require(path.read_bytes()==raw,'Saved report changed')
    same(artifact_records(output/'controls'),artifacts,'Saved artifacts changed during replay')
    return dict(schema=REPLAY_SCHEMA,status='PASS',profile=kind,report=common.receipt(path,raw),
        replayed_original_refusals=spec['count'],complete_cohort_reexecuted=True,
        complete_artifact_comparison=True,saved_outputs_unchanged=True,
        **dict.fromkeys(ZERO_COUNTS,0),**dict.fromkeys(FALSE_FLAGS,False),full_linux_acceptance='HOLD')

def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--profile',choices=tuple(PROFILES))
    parser.add_argument('--image-report',type=Path)
    parser.add_argument('--transport-report',type=Path)
    parser.add_argument('--output',type=Path)
    parser.add_argument('--verify-only',type=Path)
    args=parser.parse_args(argv)
    if args.verify_only is not None:
        require(all(v is None for v in (args.profile,args.image_report,args.transport_report,args.output)),
                'Saved verification accepts only its report')
        result=verify(args.verify_only)
    else:
        require(all(v is not None for v in (args.profile,args.image_report,args.transport_report,args.output)),
                'Explicit profile, image, transport and fresh output are required')
        result=build(args.profile,args.image_report,args.transport_report,args.output)
    print(json.dumps(result,sort_keys=True))
    return result

if __name__=='__main__':main()
