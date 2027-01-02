#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compile and bind the prepared shared VM frame without executing its body."""
from __future__ import annotations
import argparse
import ast
import json
from pathlib import Path
import re
import subprocess
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('prepared VM frame native binding requires assertions')
sys.dont_write_bytecode=True
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import author_disk_init_prepared_shared_vm_frame_v1 as author
import disk_init_prepared_shared_vm_coordinator_v1_build_support as prepared
import disk_init_vm_frame_build_support as original

identity,sha,write_json=prepared.identity,prepared.sha,prepared.write_json
compiler_support,contract=prepared.vm_compiler,prepared.vm_contract
IMPORTS={**prepared.IMPORT_SIGNATURES,'native_vfs_frame_bridge':([7,7,7],3,14,1)}
EXPORTS={**prepared.EXPORT_SIGNATURES,author.PUBLIC:([7,7,7],3,30,0)}
SCHEMA='heptakernel.prepared-shared-vm-frame-native.v1'

def source_binding():
    generated=author.generated()
    for name,raw in generated.items():assert (ROOT/name).read_bytes()==raw,name
    original.source_binding();prepared.source_binding()
    declaration=json.loads(generated[author.ABI]);source=generated[author.SOURCE]
    assert declaration['metadata']==dict(section='.hia.vabi',magic='HIAVMW01',contract=3,records=16,relocations=20)
    assert declaration['public_parameters']==['mutbuf']*3 and declaration['root_bytes']==[160,4096,81920]
    assert declaration['vm_numbers']==[9,10,11,12] and declaration['public_result']=='u32'
    assert set(re.findall(rb'^import (\w+)\(',source,re.M))=={name.encode() for name in IMPORTS}
    for name,specification in IMPORTS.items():
        assert len(re.findall(rb'"function"\s*:\s*"'+name.encode()+rb'"',source))==specification[3],name
    assert sum(row[3] for row in IMPORTS.values())==20 and len(IMPORTS)+len(EXPORTS)==16
    assert {name for name,row in IMPORTS.items() if row[2]&16}==set(contract.TERMINALS)
    return dict(source=identity(ROOT/author.SOURCE),abi=identity(ROOT/author.ABI),
        author=identity(author.__file__),pinned={name:identity(ROOT/name) for name in author.PINS},
        complete_prepared_coordinator_bodies_preserved=True,complete_original_frame_adapter_preserved=True,
        complete_original_wrapper_inverse=True,new_privileged_imports=False)

def source_paths():
    paths=set(prepared.source_paths())|set(original.source_paths())
    paths|={ROOT/name for name in (*author.PINS,author.SOURCE,author.ABI,
        'tools/author_disk_init_prepared_shared_vm_frame_v1.py',
        'tests/disk_init_prepared_shared_vm_frame_v1_build_support.py',
        'tests/test_disk_init_prepared_shared_vm_frame_v1_source.py',
        'docs/native-disk-init-prepared-shared-vm-frame-v1.md')}
    pending=[path for path in paths if path.suffix=='.py'];seen=set()
    while pending:
        path=pending.pop().resolve()
        if path in seen:continue
        assert path.is_relative_to(ROOT) and path.is_file() and not path.is_symlink();seen.add(path)
        for node in ast.walk(ast.parse(path.read_bytes())):
            names=[]
            if isinstance(node,ast.Import):names=[alias.name for alias in node.names]
            elif isinstance(node,ast.ImportFrom) and node.module:
                names=[node.module,*(node.module+'.'+alias.name for alias in node.names)]
            for name in names:
                suffix=Path(*name.split('.')).with_suffix('.py')
                for candidate in (ROOT/suffix,ROOT/'tools'/suffix,ROOT/'tests'/suffix):
                    if candidate.is_file():pending.append(candidate)
    return sorted(paths|seen)

def build(output,profile):
    output=Path(output).resolve();profile=Path(profile).resolve()
    assert not output.is_relative_to(profile) and not profile.is_relative_to(output)
    output.mkdir(parents=True,exist_ok=False);path=output/'report.json'
    result=dict(schema=SCHEMA,status='FAIL',output=str(output),compiler_attempts=[],
        subject_calls=0,privileged_executions=0,guest_executions=0,provider_linked=False,
        complete_runtime_stack_proved=False,default_runtime_adopted=False,full_linux_acceptance='HOLD')
    try:
        result['binding']=source_binding()
        result['source_inputs']={str(path.relative_to(ROOT)):identity(path) for path in source_paths()}
        for name,row in result['source_inputs'].items():
            target=output/'inputs'/name;target.parent.mkdir(parents=True,exist_ok=True)
            raw=(ROOT/name).read_bytes();assert sha(raw)==row['sha256'];target.write_bytes(raw);target.chmod(row['mode'])
        result['original_profile']=str(profile);result['qualification']=compiler_support.validate_compiler(profile)
        result['profile_inventory']=prepared.tree_inventory(profile)
        copied=output/'vm-views-profile';prepared.copy_tree(profile,copied,result['profile_inventory'])
        result['copied_qualification']=compiler_support.validate_compiler(copied)
        compiler=copied/'compiler-rebuilt-2';result['compiler']=identity(compiler)
        assert (result['compiler']['sha256'],result['compiler']['bytes'])==(prepared.COMPILER_SHA,prepared.COMPILER_BYTES)
        directory=output/'objects';directory.mkdir();source=(ROOT/author.SOURCE).read_bytes()
        (directory/'prepared-vm-frame.hepta').write_bytes(source);runs=[]
        for index in range(2):
            row=dict(index=index,argv=[str(compiler)],environment={'PATH':''},source_sha256=sha(source),
                attempted=True,known_return=False,timeout_seconds=60)
            result['compiler_attempts'].append(row);write_json(path,result)
            process=subprocess.run(row['argv'],input=source,env={'PATH':''},capture_output=True,timeout=60)
            stdout=directory/f'compile-{index}.stdout';stderr=directory/f'compile-{index}.stderr'
            stdout.write_bytes(process.stdout);stderr.write_bytes(process.stderr)
            row.update(known_return=True,exit_code=process.returncode,stdout=identity(stdout),stderr=identity(stderr))
            write_json(path,result);assert process.returncode==0 and not process.stderr and process.stdout.startswith(b'\x7fELF')
            observed=contract.inspect_object(process.stdout,imports=IMPORTS,exports=EXPORTS)
            assert len(observed['records'])==16 and len(observed['relocations'])==20;runs.append(process.stdout)
        assert runs[0]==runs[1]
        target=directory/'prepared-vm-frame.o';target.write_bytes(runs[0])
        result.update(status='COMPILED_STATIC',object=identity(target),contract=observed,completed_object_compiler_invocations=2)
        result['artifacts']={name:row for name,row in prepared.tree_inventory(output).items() if name!='report.json'}
        verify(result)
    except BaseException as error:
        result.update(status='FAIL',error=repr(error));raise
    finally:write_json(path,result)
    return result

def verify(result):
    assert result['schema']==SCHEMA and result['status']=='COMPILED_STATIC'
    assert result['binding']==source_binding()
    output=Path(result['output']);profile=Path(result['original_profile']);copied=output/'vm-views-profile'
    assert set(result['source_inputs'])=={str(path.relative_to(ROOT)) for path in source_paths()}
    for name,row in result['source_inputs'].items():
        assert identity(ROOT/name)==row and prepared.relative_identity(identity(output/'inputs'/name))==prepared.relative_identity(row)
    assert compiler_support.validate_compiler(profile)==result['qualification']
    assert compiler_support.validate_compiler(copied)==result['copied_qualification']
    assert prepared.tree_inventory(profile)==prepared.tree_inventory(copied)==result['profile_inventory']
    assert identity(result['compiler']['path'])==result['compiler']
    assert identity(result['object']['path'])==result['object']
    raw=Path(result['object']['path']).read_bytes();source=(ROOT/author.SOURCE).read_bytes()
    assert (output/'objects/prepared-vm-frame.hepta').read_bytes()==source
    assert contract.inspect_object(raw,imports=IMPORTS,exports=EXPORTS)==result['contract']
    assert len(result['contract']['records'])==16 and len(result['contract']['relocations'])==20
    assert result['completed_object_compiler_invocations']==len(result['compiler_attempts'])==2
    for index,row in enumerate(result['compiler_attempts']):
        assert row['index']==index and row['attempted'] and row['known_return'] and row['exit_code']==0
        assert row['argv']==[result['compiler']['path']] and row['environment']=={'PATH':''}
        assert row['source_sha256']==sha(source) and row['timeout_seconds']==60
        for key in ('stdout','stderr'):assert identity(row[key]['path'])==row[key]
        assert Path(row['stdout']['path']).read_bytes()==raw and row['stderr']['bytes']==0
    assert {name:row for name,row in prepared.tree_inventory(output).items() if name!='report.json'}==result['artifacts']
    assert result['subject_calls']==result['privileged_executions']==result['guest_executions']==0
    assert not any(result[key] for key in ('provider_linked','complete_runtime_stack_proved','default_runtime_adopted'))
    assert result['full_linux_acceptance']=='HOLD'
    return result

def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--output',type=Path)
    parser.add_argument('--vm-views-compiler-dir',type=Path);parser.add_argument('--verify-report',type=Path)
    args=parser.parse_args()
    if args.verify_report:result=verify(json.loads(args.verify_report.read_bytes()))
    else:
        assert args.output and args.vm_views_compiler_dir;result=build(args.output,args.vm_views_compiler_dir)
    print(json.dumps(dict(status=result['status'],object_bytes=result['object']['bytes'],records=16,relocations=20,
        subject_calls=0,privileged_executions=0)))

if __name__=='__main__':main()
