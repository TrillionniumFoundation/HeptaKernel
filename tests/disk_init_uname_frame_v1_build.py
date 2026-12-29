#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compile and bind the owned-usercopy uname route with retained ABI checks."""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys
if sys.flags.optimize or not __debug__:
    raise SystemExit('Native uname route binding requires Python assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import author_disk_init_uname_frame_v1 as author
import disk_init_usercopy_frame_build_support as retained
import bootstrap_hia_user_views as bootstrap
import userviews_contract as contract

SOURCE,ABI,EXPORT=author.SOURCE,author.ABI,author.EXPORT
EXPORTS={EXPORT:([7,7,7],3,30,0)}
IMPORTS=dict(retained.IMPORTS)
IMPORTS['native_disk_init_usercopy_plan']=([6,6,7],1,14,6)
IMPORTS['native_disk_init_usercopy']=([6,6,7],1,30,6)
IMPORTS[author.OWNER]=([7],3,12,1)
sha=lambda raw:hashlib.sha256(raw).hexdigest()
identity=retained.identity
write_json=retained.write_json

def source_paths():
    return sorted(set(retained.source_paths())|{
        SOURCE,ABI,Path(author.__file__).resolve(),Path(__file__).resolve(),
        author.OWNER_SOURCE,ROOT/'compatibility/uname64-initial-v1-abi.json',
        ROOT/'tools/author_uname64_initial_v1.py'})

def source_binding():
    old=retained.source_binding()
    source,abi=author.compose()
    assert SOURCE.read_bytes()==source
    assert ABI.read_bytes()==(json.dumps(abi,indent=2,sort_keys=True)+'\n').encode()
    assert abi['root_bytes']==[160,4096,122880]
    assert abi['regions']==retained.REGIONS
    assert abi['retained']['exact_inverse_reconstruction']
    assert abi['owned']['requested_bytes']==390
    assert abi['owned']['planned_prefix_bound_checked_before_transfer']
    assert abi['owned']['admitted_prefix_is_copied']
    assert not abi['default_runtime_adopted']
    return dict(source=identity(SOURCE),abi=identity(ABI),retained=old,
        exact_inverse_reconstruction=True,initial_identity=identity(author.OWNER_SOURCE))

def compile_source(output,compiler):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    compiler=Path(compiler).resolve();source=SOURCE.read_bytes()
    copied=output/'disk-init-uname-frame-v1.hepta';copied.write_bytes(source)
    runs=[];receipts={}
    for index in range(2):
        process=subprocess.run([str(compiler)],input=source,capture_output=True,
            env={'PATH':''},timeout=90)
        for stream in ('stdout','stderr'):
            p=output/f'compile-{index}.{stream}'
            p.write_bytes(getattr(process,stream));receipts[p.name]=identity(p)
        assert process.returncode==0 and process.stdout.startswith(b'\x7fELF'),(
            process.returncode,process.stderr)
        runs.append(process.stdout)
    assert runs[0]==runs[1]
    observed=contract.inspect_object(runs[0],imports=IMPORTS,exports=EXPORTS)
    assert len(observed['records'])==21 and len(observed['relocations'])==38
    obj=output/'disk-init-uname-frame-v1.o';obj.write_bytes(runs[0])
    return dict(path=str(obj),object_sha256=sha(runs[0]),source=identity(copied),
        original_source=identity(SOURCE),source_sha256=sha(source),compiler=identity(compiler),
        empty_PATH_identical_compiles=2,compile_outputs=receipts,contract=observed,
        text_bytes=observed['text_bytes'],text_sha256=observed['text_sha256'],
        actual_privileged_executions=0)

def build(output,args):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    directory=Path(args.user_views_compiler_dir).resolve()
    compiler=directory/'compiler-rebuilt-2'
    report=dict(schema='heptakernel.disk-init-uname-frame-native-build.v1',status='FAIL',
        output=str(output),runtime_qualified=False,actual_privileged_calls=0,
        guest_executions=0,native_prelink_gate=False,default_runtime_adopted=False,
        unified_mixed_profile_gate_claimed=False,full_linux_acceptance='HOLD')
    try:
        report['binding']=source_binding()
        report['compiler_qualification']=bootstrap.validate_compiler(directory)
        report['compiler']=identity(compiler)
        report['source_inputs']={str(p):identity(p) for p in source_paths()}
        for name,row in report['source_inputs'].items():
            target=output/'inputs'/Path(name).relative_to(ROOT)
            target.parent.mkdir(parents=True,exist_ok=True)
            raw=Path(name).read_bytes()
            assert sha(raw)==row['sha256'];target.write_bytes(raw)
        report['native']=compile_source(output/'objects',compiler)
        report.update(status='COMPILED',exports=list(EXPORTS),imports=list(IMPORTS),
            identical_native_compiles=2)
        verify(report);report['every_source_tool_and_object_reread']=True
    except BaseException as error:
        report.update(status='FAIL',error=repr(error));raise
    finally:
        write_json(output/'report.json',report)
    return report

def verify(built):
    assert built['schema']=='heptakernel.disk-init-uname-frame-native-build.v1'
    assert built['status']=='COMPILED' and built['binding']==source_binding()
    assert built['compiler_qualification']==bootstrap.validate_compiler(Path(built['compiler']['path']).parent)
    assert identity(built['compiler']['path'])==built['compiler']
    assert set(built['source_inputs'])=={str(p) for p in source_paths()}
    for name,row in built['source_inputs'].items():
        assert identity(name)==row
        snapshot=Path(built['output'])/'inputs'/Path(name).relative_to(ROOT)
        assert sha(snapshot.read_bytes())==row['sha256']
    row=built['native'];raw=Path(row['path']).read_bytes()
    assert sha(raw)==row['object_sha256'] and row['original_source']==identity(SOURCE)
    assert identity(row['source']['path'])==row['source']
    assert Path(row['source']['path']).read_bytes()==SOURCE.read_bytes()
    assert row['source_sha256']==sha(SOURCE.read_bytes()) and row['compiler']==built['compiler']
    assert row['empty_PATH_identical_compiles']==built['identical_native_compiles']==2
    assert row['actual_privileged_executions']==0
    assert set(row['compile_outputs'])=={
        f'compile-{index}.{stream}' for index in range(2) for stream in ('stdout','stderr')}
    for name,receipt in row['compile_outputs'].items():
        assert identity(receipt['path'])==receipt
        if name.endswith('.stdout'):assert Path(receipt['path']).read_bytes()==raw
    observed=contract.inspect_object(raw,imports=IMPORTS,exports=EXPORTS)
    assert observed==row['contract']
    assert (row['text_bytes'],row['text_sha256'])==(observed['text_bytes'],observed['text_sha256'])
    assert len(observed['records'])==21 and len(observed['relocations'])==38
    assert built['exports']==list(EXPORTS) and built['imports']==list(IMPORTS)
    assert not built['runtime_qualified'] and not built['native_prelink_gate']
    assert built['actual_privileged_calls']==built['guest_executions']==0
    assert not built['unified_mixed_profile_gate_claimed'] and not built['default_runtime_adopted']
    assert built['full_linux_acceptance']=='HOLD'
    return built

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--user-views-compiler-dir',type=Path)
    parser.add_argument('--output',type=Path)
    parser.add_argument('--replay-report',type=Path)
    args=parser.parse_args()
    if args.replay_report:
        verify(json.loads(args.replay_report.read_bytes()))
        print(json.dumps(dict(status='PASS',mode='saved-replay',new_subject_executions=0)))
    else:
        assert args.user_views_compiler_dir and args.output
        result=build(args.output,args)
        print(json.dumps(dict(status=result['status'],report=str(args.output/'report.json'),
            object=result['native']['path'],runtime_qualified=False)))
