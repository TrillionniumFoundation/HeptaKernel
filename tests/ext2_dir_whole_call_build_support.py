#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compile and reread the whole-call User-view directory object."""
from __future__ import annotations
import argparse
import json
from pathlib import Path
import subprocess
import sys
import time

if not __debug__ or sys.flags.optimize:
    raise SystemExit('Owned copyout binding requires assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import author_ext2_dir_whole_call as author
import ext2_dir_owned_copyout_build_support as original
import bootstrap_hia_user_views as compiler_support
import userviews_contract as object_contract

SOURCE, ABI = author.SOURCE, author.ABI
IMPORTS = {
    "native_ext2_dir_owned_field_plan_v2": ([6,6,7],1,14,1),
    "native_disk_init_usercopy_plan": ([6,6,7],1,14,1),
    "native_disk_init_usercopy": ([6,6,7],1,30,1),
}
EXPORTS = {name: ([7,7,7],1,30,0) for name in author.EXPORTS}
SCHEMA = 'heptakernel.native-ext2-dir-whole-call-build.v1'
sha = author.digest


def identity(path):
    path=Path(path).resolve();raw=path.read_bytes()
    return dict(path=str(path),bytes=len(raw),sha256=sha(raw))


def write_json(path,value):
    path=Path(path);temp=path.with_suffix(path.suffix+'.new')
    temp.write_text(json.dumps(value,sort_keys=True,indent=2)+'\n');temp.replace(path)


def source_paths():
    paths=set(original.source_paths())|{SOURCE,ABI,Path(__file__).resolve(),Path(author.__file__).resolve(),
        Path(original.__file__).resolve(),ROOT/'src/ext2_dir_owned_field_plan_v2.hepta',
        ROOT/'compatibility/native-ext2-dir-owned-field-plan-v2-abi.json'}
    return sorted(paths)


def source_binding():
    raw,abi=author.author()
    assert SOURCE.read_bytes()==raw and json.loads(ABI.read_bytes())==abi
    assert abi['profile']==object_contract.PROFILE and abi['root_bytes']==[160,122880,1336192]
    assert abi['exports']==list(EXPORTS) and abi['result_code']==1 and abi['effects']==30
    assert len(IMPORTS)==3 and sum(row[3] for row in IMPORTS.values())==3
    assert {name for name,row in IMPORTS.items() if row[2]&16}=={'native_disk_init_usercopy'}
    assert all(raw.count(('"function":"'+name+'"').encode())==row[3] for name,row in IMPORTS.items())
    return dict(source=identity(SOURCE),abi=identity(ABI),contract=abi,
        complete_recomposition_byte_identical=True,expected_metadata_records=5,expected_external_relocations=3)


def inspect_object(raw):
    result=object_contract.inspect_object(raw,imports=IMPORTS,exports=EXPORTS)
    assert len(result['records'])==5 and len(result['relocations'])==3
    assert {r['target'] for r in result['relocations']}==set(IMPORTS)
    return result


def compile_source(output,compiler):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    source=SOURCE.read_bytes();input_path=output/'source.hepta';input_path.write_bytes(source)
    compiler=Path(compiler).resolve()
    receipt=dict(schema='heptakernel.whole-call-directory-compile.v1',status='FAIL',
        source=identity(input_path),original_source=identity(SOURCE),compiler=identity(compiler),runs=[],
        native_calls=0,actual_privileged_calls=0,guest_executions=0)
    results=[]
    try:
        for index in range(2):
            start=time.monotonic();timeout=False
            try:
                process=subprocess.run([str(compiler)],input=source,capture_output=True,cwd=output,
                    env={'PATH':''},timeout=90)
                stdout,stderr,code=process.stdout,process.stderr,process.returncode
            except subprocess.TimeoutExpired as error:
                stdout,stderr,code=error.stdout or b'',error.stderr or b'',None;timeout=True
            streams={}
            for name,raw in (('stdout',stdout),('stderr',stderr)):
                path=output/('compile-%d.%s'%(index,name));path.write_bytes(raw);streams[name]=identity(path)
            receipt['runs'].append(dict(index=index,command=[str(compiler)],cwd=str(output),
                environment={'PATH':''},timeout_seconds=90,elapsed_seconds=time.monotonic()-start,
                exit_code=code,timed_out=timeout,**streams))
            write_json(output/'compile-report.json',receipt)
            assert not timeout and code==0,('Native compiler failed',index,code,stderr)
            assert stdout.startswith(b'\x7fELF'),'Native compiler did not emit ELF'
            results.append(stdout)
        assert results[0]==results[1],'Repeated compiler outputs differ'
        contract=inspect_object(results[0]);path=output/'whole-call.o';path.write_bytes(results[0])
        assert source==SOURCE.read_bytes() and identity(compiler)==receipt['compiler']
        receipt.update(status='COMPILED',object=identity(path),contract=contract,identical_native_compiles=2)
    except BaseException as error:
        receipt.update(status='FAIL',error=repr(error));raise
    finally:write_json(output/'compile-report.json',receipt)
    return receipt


def build(output,user_views_compiler_dir):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    directory=Path(user_views_compiler_dir).resolve();compiler=directory/'compiler-rebuilt-2'
    report=dict(schema=SCHEMA,status='FAIL',output=str(output),runtime_qualified=False,
        native_prelink_gate=False,unified_mixed_profile_gate_claimed=False,default_runtime_integrated=False,
        native_calls=0,actual_privileged_calls=0,guest_executions=0,full_linux_acceptance='HOLD')
    try:
        report['binding']=source_binding();report['compiler_qualification']=compiler_support.validate_compiler(directory)
        report['compiler']=identity(compiler);report['source_inputs']={}
        for path in source_paths():
            relative=path.relative_to(ROOT).as_posix();original=identity(path);raw=path.read_bytes()
            assert sha(raw)==original['sha256']
            target=output/'inputs'/relative;target.parent.mkdir(parents=True,exist_ok=True);target.write_bytes(raw)
            report['source_inputs'][relative]=original
        report['compile']=compile_source(output/'objects',compiler)
        report.update(status='COMPILED',identical_native_compiles=2,native=report['compile']['object'],
            object_binding=report['compile']['contract'])
        verify(report);report['every_source_tool_compiler_and_object_reread']=True
    except BaseException as error:
        report.update(status='FAIL',error=repr(error));raise
    finally:write_json(output/'report.json',report)
    return report


def verify(report):
    assert report['schema']==SCHEMA and report['status']=='COMPILED'
    for key in ('runtime_qualified','native_prelink_gate','unified_mixed_profile_gate_claimed','default_runtime_integrated'):
        assert report[key] is False
    for key in ('native_calls','actual_privileged_calls','guest_executions'):assert type(report[key]) is int and report[key]==0
    assert report['full_linux_acceptance']=='HOLD' and report['binding']==source_binding()
    compiler=Path(report['compiler']['path']);output=Path(report['output']).resolve()
    assert report['compiler_qualification']==compiler_support.validate_compiler(compiler.parent)
    assert identity(compiler)==report['compiler']
    paths={p.relative_to(ROOT).as_posix():p for p in source_paths()}
    assert set(report['source_inputs'])==set(paths)
    for relative,path in paths.items():
        item=report['source_inputs'][relative];assert identity(path)==item
        raw=(output/'inputs'/relative).read_bytes();assert len(raw)==item['bytes'] and sha(raw)==item['sha256']
    compiled=report['compile'];assert compiled==json.loads((output/'objects/compile-report.json').read_bytes())
    assert compiled['status']=='COMPILED' and compiled['compiler']==report['compiler']
    assert compiled['original_source']==identity(SOURCE)
    input_path=output/'objects/source.hepta'
    assert identity(input_path)==compiled['source'] and input_path.read_bytes()==SOURCE.read_bytes()
    path=output/'objects/whole-call.o';raw=path.read_bytes()
    assert identity(path)==compiled['object']==report['native']
    assert inspect_object(raw)==compiled['contract']==report['object_binding']
    assert compiled['identical_native_compiles']==report['identical_native_compiles']==len(compiled['runs'])==2
    for i,run in enumerate(compiled['runs']):
        assert run['index']==i and run['command']==[str(compiler)] and run['cwd']==str(output/'objects')
        assert run['environment']=={'PATH':''} and run['timeout_seconds']==90 and run['exit_code']==0 and run['timed_out'] is False
        for stream in ('stdout','stderr'):
            assert identity(output/'objects'/('compile-%d.%s'%(i,stream)))==run[stream]
        assert Path(run['stdout']['path']).read_bytes()==raw
    for key in ('native_calls','actual_privileged_calls','guest_executions'):assert compiled[key]==0
    return report


def readback(report_path):
    report_path=Path(report_path).resolve();original=identity(report_path)
    report=verify(json.loads(report_path.read_bytes()));assert identity(report_path)==original
    return dict(schema=SCHEMA+'.readback',status='PASS',original_report=original,native=report['native'],
        historical_compiler_invocations=2,actual_new_compiler_invocations=0,native_calls=0,
        actual_privileged_calls=0,guest_executions=0,full_linux_acceptance='HOLD')


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--user-views-compiler-dir',type=Path)
    parser.add_argument('--output',type=Path);parser.add_argument('--verify-report',type=Path);args=parser.parse_args()
    if args.verify_report:
        if args.output or args.user_views_compiler_dir:parser.error('readback takes only --verify-report')
        report=readback(args.verify_report)
    else:
        if not args.output or not args.user_views_compiler_dir:parser.error('build needs compiler directory and fresh output')
        report=build(args.output,args.user_views_compiler_dir)
    print(json.dumps({key:report[key] for key in ('status','native','native_calls','guest_executions')},sort_keys=True))

