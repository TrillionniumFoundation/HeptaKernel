#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compile the cold caller and bind both real provider objects without executing them."""
from __future__ import annotations
import argparse
import ast
import json
import os
from pathlib import Path
import subprocess
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('prepared cold caller native binding requires assertions')
sys.dont_write_bytecode=True
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import author_disk_init_prepared_anon_start_v1 as author
import bootstrap_hia_panoncall as compiler_support
import panoncall_contract as contract
import disk_init_prepared_shared_vm_coordinator_v1_build_support as vm
import disk_init_brk_boot_prepare_v1_build_support as ordinary
from hia_link_views_support import abi_records

SCHEMA='heptakernel.prepared-anon-start-static-binding.v1'
IMPORTS={author.PREPARE:([6,7],1,14,1),author.TERMINAL:([6,6,7],1,30,1)}
EXPORTS={author.EXPORT:([6,7,7],1,30,0)}
identity,sha,write_json=vm.identity,vm.sha,vm.write_json

def source_binding():
    generated=author.generated()
    for path,raw in generated.items():assert (ROOT/path).read_bytes()==raw,path
    declaration=json.loads(generated[author.ABI])
    assert declaration['metadata']==dict(section='.hia.pabi',magic='HIAPAW01',contract=11,records=3,relocations=2)
    assert (contract.PROFILE,contract.SECTION,contract.MAGIC,contract.CONTRACT)==(
        author.PROFILE,'.hia.pabi',b'HIAPAW01',11)
    assert contract.TERMINALS=={author.TERMINAL:([6,6,7],1,30)}
    return dict(source=identity(ROOT/author.SOURCE),abi=identity(ROOT/author.ABI),
        author=identity(ROOT/'tools/author_disk_init_prepared_anon_start_v1.py'),
        pinned={name:identity(ROOT/name) for name in author.PINNED})

def source_paths():
    paths=set(compiler_support.input_paths())|set(vm.source_paths())|set(ordinary.source_paths())
    paths|={ROOT/path for path in (*author.PINNED,author.SOURCE,author.ABI,
        'tools/author_disk_init_prepared_anon_start_v1.py',
        'tests/test_disk_init_prepared_anon_start_v1_source.py',
        'tests/disk_init_prepared_anon_start_v1_build_support.py')}
    paths|={compiler_support.LOCK,Path(contract.__file__).resolve()}
    pending=[path for path in paths if path.suffix=='.py'];seen=set()
    while pending:
        path=pending.pop().resolve()
        if path in seen:continue
        assert path.is_relative_to(ROOT) and path.is_file() and not path.is_symlink()
        seen.add(path)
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

def provider_bindings(caller_raw,vm_report,ordinary_report):
    caller=contract.inspect_object(caller_raw,imports=IMPORTS,exports=EXPORTS)
    assert len(caller['records'])==3 and len(caller['relocations'])==2
    # These readers inspect original saved native outputs; they perform no
    # subject export calls and do not reinterpret privilege as ordinary ABI.
    vm.verify(vm_report);ordinary.verify(ordinary_report)
    vm_object=Path(vm_report['caller']['object']['path'])
    provider=vm.vm_contract.inspect_object(vm_object.read_bytes(),
        imports=vm.IMPORT_SIGNATURES,exports=vm.EXPORT_SIGNATURES)
    ordinary_object=Path(ordinary_report['modules']['correct']['objects']['adapter']['path'])
    records=abi_records(ordinary_object)
    bindings=[]
    for name,targets,expected_contract in (
        (author.PREPARE,records,1),(author.TERMINAL,provider['records'],3)):
        incoming=[row for row in caller['records'] if row['name']==name and row['kind']==1]
        outgoing=[row for row in targets if row['name']==name and row['kind']==2]
        assert len(incoming)==len(outgoing)==1
        left,right=incoming[0],outgoing[0]
        assert left['contract']==11 and right['contract']==expected_contract
        for key in ('parameters','result','effects','register_words'):assert left[key]==right[key],(name,key)
        bindings.append(dict(name=name,caller_contract=11,provider_contract=expected_contract,
            parameters=left['parameters'],result=left['result'],effects=left['effects'],register_words=left['register_words']))
    return dict(caller=caller,bindings=bindings,ordinary_object=identity(ordinary_object),
        prepared_vm_object=identity(vm_object),prepared_vm_records=len(provider['records']),
        prepared_vm_relocations=len(provider['relocations']),complete_privilege_metadata_preserved=True,
        linked=False,whole_graph_native_gate=False,privileged_execution=False)

def build(output,*,prepared_anoncall_compiler_dir,vm_build_report,boot_build_report):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    report_path=output/'report.json'
    result=dict(schema=SCHEMA,status='FAIL',output=str(output),compiler_attempts=[],
        subject_calls=0,privileged_calls=0,guest_executions=0,caller_linked=False,
        complete_runtime_stack_proved=False,default_runtime_adopted=False,full_linux_acceptance='HOLD')
    try:
        result['binding']=source_binding()
        result['source_inputs']={str(path.relative_to(ROOT)):identity(path) for path in source_paths()}
        for relative,row in result['source_inputs'].items():
            target=output/'inputs'/relative;target.parent.mkdir(parents=True,exist_ok=True)
            raw=(ROOT/relative).read_bytes();assert sha(raw)==row['sha256']
            target.write_bytes(raw);target.chmod(row['mode'])
        profile=Path(prepared_anoncall_compiler_dir).resolve()
        result['compiler_qualification']=compiler_support.validate_compiler(profile)
        result['original_profile']=str(profile);result['profile_inventory']=vm.tree_inventory(profile)
        copied=output/'compiler-profile';vm.copy_tree(profile,copied,result['profile_inventory'])
        result['copied_compiler_qualification']=compiler_support.validate_compiler(copied)
        compiler=copied/'compiler-rebuilt-2';result['compiler']=identity(compiler)
        result['vm_build_report']=identity(vm_build_report)
        result['boot_build_report']=identity(boot_build_report)
        prepared=json.loads(Path(vm_build_report).read_bytes());boot=json.loads(Path(boot_build_report).read_bytes())
        vm.verify(prepared);ordinary.verify(boot)
        objects=output/'objects';objects.mkdir()
        source=(ROOT/author.SOURCE).read_bytes();(objects/'cold-caller.hepta').write_bytes(source)
        streams=[]
        for index in range(2):
            record=dict(index=index,attempted=True,known_return=False,source_sha256=sha(source),
                        compiler_sha256=result['compiler']['sha256'],empty_PATH=True)
            result['compiler_attempts'].append(record);write_json(report_path,result)
            run=subprocess.run([str(compiler)],input=source,capture_output=True,env={'PATH':''},timeout=60)
            stdout=objects/f'compile-{index}.stdout';stderr=objects/f'compile-{index}.stderr'
            stdout.write_bytes(run.stdout);stderr.write_bytes(run.stderr)
            record.update(known_return=True,exit_code=run.returncode,stdout=identity(stdout),stderr=identity(stderr))
            write_json(report_path,result)
            assert run.returncode==0 and run.stdout.startswith(b'\x7fELF') and not run.stderr,record
            streams.append(run.stdout)
        assert streams[0]==streams[1]
        target=objects/'cold-caller.o';target.write_bytes(streams[0]);result['object']=identity(target)
        result['provider_bindings']=provider_bindings(streams[0],prepared,boot)
        result.update(status='COMPILED_STATIC',completed_object_compiler_invocations=2)
        verify(result)
    except BaseException as error:
        result.update(status='FAIL',error=repr(error));raise
    finally:write_json(report_path,result)
    return result

def verify(result):
    assert result['schema']==SCHEMA and result['status']=='COMPILED_STATIC'
    assert result['binding']==source_binding()
    output=Path(result['output'])
    assert set(result['source_inputs'])=={str(path.relative_to(ROOT)) for path in source_paths()}
    for relative,row in result['source_inputs'].items():
        assert identity(ROOT/relative)==row
        saved=identity(output/'inputs'/relative)
        assert vm.relative_identity(saved)==vm.relative_identity(row)
    profile=Path(result['original_profile']);copied=output/'compiler-profile'
    assert vm.tree_inventory(profile)==vm.tree_inventory(copied)==result['profile_inventory']
    assert compiler_support.validate_compiler(profile)==result['compiler_qualification']
    assert compiler_support.validate_compiler(copied)==result['copied_compiler_qualification']
    assert identity(result['compiler']['path'])==result['compiler']
    for key in ('vm_build_report','boot_build_report'):assert identity(result[key]['path'])==result[key]
    actual=Path(result['object']['path']).read_bytes();assert identity(result['object']['path'])==result['object']
    assert (output/'objects/cold-caller.hepta').read_bytes()==(ROOT/author.SOURCE).read_bytes()
    assert len(result['compiler_attempts'])==result['completed_object_compiler_invocations']==2
    for index,record in enumerate(result['compiler_attempts']):
        assert record['index']==index and record['attempted'] and record['known_return'] and record['empty_PATH']
        assert record['exit_code']==0 and record['source_sha256']==result['binding']['source']['sha256']
        assert record['compiler_sha256']==result['compiler']['sha256']
        assert identity(record['stdout']['path'])==record['stdout'] and Path(record['stdout']['path']).read_bytes()==actual
        assert identity(record['stderr']['path'])==record['stderr'] and record['stderr']['bytes']==0
    prepared=json.loads(Path(result['vm_build_report']['path']).read_bytes())
    boot=json.loads(Path(result['boot_build_report']['path']).read_bytes())
    assert provider_bindings(actual,prepared,boot)==result['provider_bindings']
    assert result['subject_calls']==result['privileged_calls']==result['guest_executions']==0
    assert not any(result[key] for key in ('caller_linked','complete_runtime_stack_proved','default_runtime_adopted'))
    assert result['full_linux_acceptance']=='HOLD'
    return result

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--verify-report',type=Path)
    parser.add_argument('--prepared-anoncall-compiler-dir',type=Path)
    parser.add_argument('--vm-build-report',type=Path)
    parser.add_argument('--boot-build-report',type=Path)
    parser.add_argument('--output',type=Path)
    args=parser.parse_args()
    if args.verify_report:result=verify(json.loads(args.verify_report.read_bytes()))
    else:
        assert all((args.output,args.prepared_anoncall_compiler_dir,args.vm_build_report,args.boot_build_report))
        result=build(args.output,prepared_anoncall_compiler_dir=args.prepared_anoncall_compiler_dir,
                     vm_build_report=args.vm_build_report,boot_build_report=args.boot_build_report)
    print(json.dumps(dict(status=result['status'],object_bytes=result['object']['bytes'],
        bindings=len(result['provider_bindings']['bindings']),subject_calls=0,privileged_calls=0)))

if __name__=='__main__':main()
