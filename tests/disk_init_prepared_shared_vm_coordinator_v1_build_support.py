#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compile one prepared VM caller; do not link providers or execute exports."""
from __future__ import annotations
import argparse
import ast
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('prepared VM static binding requires assertions')
sys.dont_write_bytecode=True
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import author_disk_init_prepared_shared_vm_coordinator_v1 as author
import bootstrap_hia_vm_views as vm_compiler
import vm_views_contract as vm_contract

SCHEMA='heptakernel.disk-init-prepared-shared-vm-static-build.v1'
SOURCE=ROOT/'src/disk_init_prepared_shared_vm_coordinator_v1.hepta'
ABI=ROOT/'compatibility/disk-init-prepared-shared-vm-coordinator-v1-abi.json'
WIRE=ROOT/'compatibility/disk-init-prepared-shared-vm-coordinator-v1-contract.json'
BUILDER=Path(__file__).resolve()
TEST=ROOT/'tests/test_disk_init_prepared_shared_vm_coordinator_v1_static.py'
DOC=ROOT/'docs/native-disk-init-prepared-shared-vm-coordinator-v1-static.md'
PINS={
 'src/disk_init_prepared_shared_vm_coordinator_v1.hepta':'94b884a3c6cb7b70c333a9be305636d9cebc69616d275d5a9babb213d86fd548',
 'compatibility/disk-init-prepared-shared-vm-coordinator-v1-abi.json':'90e281245f8490a0e52b1c0b95fb405e77b308f9ad8e9818f21ebf24deb359ea',
 'compatibility/disk-init-prepared-shared-vm-coordinator-v1-contract.json':'a8600abd5c27473d5800347757c91906990b9ba694e417cdcd35a968fa9f8aa1',
 'tools/author_disk_init_prepared_shared_vm_coordinator_v1.py':'c4f487b836b2c7507477ea387728e33b60595227b9f281a8f4148f110d06d186',
 'tools/bootstrap_hia_vm_views.py':'3c220e646d34e2b9f7955543a192e477c7d990344a6b3c59be536ce8f7c517a8',
 'tools/vm_views_contract.py':'08ad1afdeaf23813e9292679ec0234d59baf8283dc592fcfd126ed93a3d1c509',
 'compatibility/hia-vm-views-toolchain-lock.json':'485dd8295dcdbda2c5b39bf19bfb38e8c9500c5e9caad05ee315d0fcbd731ae8',
}
COMPILER_SHA='e8f98924d8bef0afab70db03a9dc8db6f729724b64da0606b76dc55f2742290b'
COMPILER_BYTES=885855
EXPORTS={
 'init':'native_disk_init_prepared_shared_anon_init_v1',
 'anonymous_syscall':'native_disk_init_prepared_shared_anon_syscall_v1',
 'brk_syscall':'native_disk_init_prepared_brk_syscall_v1',
}
EXPORT_SIGNATURES={name:([6,6,7],1,30,0) for name in EXPORTS.values()}
IMPORT_SIGNATURES={
 'native_disk_init_combined_ownership':([6,6,6],1,10,2),
 'native_disk_init_pmm_pages':([6,7,7],3,14,1),
 'native_disk_init_anon_map':([6,7,7],3,14,2),
 'native_disk_init_anon_shadow':([6,7,7],3,14,2),
 'native_disk_init_brk_init':([6,7,1],1,14,1),
 'native_disk_init_brk_finish':([7,6,1],1,14,2),
 'native_disk_init_brk_shadow':([6,7,7],1,14,2),
 'native_disk_init_brk_prepare_capture_v1':([7],1,14,1),
 'native_disk_init_brk_prepare_v1':([6,6,7],1,14,1),
 'native_disk_init_anon_publish':([6,7,6],1,30,4),
 'native_disk_init_anon_zero':([6,6,6],1,30,1),
}
SCOPE=dict(subject_native_calls=0,privileged_executions=0,guest_executions=0,
 physical_campaigns=0,ordinary_native_gate_calls=0,provider_objects_compiled=0,
 real_privileged_objects_compiled=False,real_privileged_objects_loaded=False,
 ordinary_provider_admission_qualified=False,ordinary_provider_bindings_qualified=False,
 caller_linked=False,full_runtime_stack_proved=False,whole_caller_stack_proved=False,
 unified_mixed_profile_native_gate=False,runtime_route_installed=False,
 default_runtime_adopted=False,full_linux_acceptance='HOLD')
sha=lambda raw:hashlib.sha256(raw).hexdigest()


def identity(path):
    path=Path(path)
    assert not path.is_symlink(),('symlink input',str(path))
    info=path.stat();assert stat.S_ISREG(info.st_mode),str(path)
    raw=path.read_bytes()
    return dict(path=str(path.resolve()),bytes=len(raw),sha256=sha(raw),
                mode=stat.S_IMODE(info.st_mode))


def relative_identity(row):
    return {name:row[name] for name in ('bytes','sha256','mode')}


def tree_inventory(directory):
    directory=Path(directory)
    assert directory.is_dir() and not directory.is_symlink()
    rows={}
    for path in sorted(directory.rglob('*')):
        assert not path.is_symlink(),('symlink artifact',str(path))
        if path.is_dir():continue
        rows[path.relative_to(directory).as_posix()]=relative_identity(identity(path))
    return rows


def copy_tree(source,destination,expected):
    source=Path(source);destination=Path(destination)
    assert not destination.resolve().is_relative_to(source.resolve())
    assert tree_inventory(source)==expected
    destination.mkdir(parents=True,exist_ok=False)
    for name,row in expected.items():
        raw=(source/name).read_bytes()
        assert len(raw)==row['bytes'] and sha(raw)==row['sha256']
        target=destination/name;target.parent.mkdir(parents=True,exist_ok=True)
        target.write_bytes(raw);target.chmod(row['mode'])
    assert tree_inventory(source)==tree_inventory(destination)==expected


def write_json(path,value):
    path=Path(path);temporary=path.with_name('.'+path.name+'.next')
    with temporary.open('w',encoding='utf-8') as stream:
        json.dump(value,stream,indent=2,sort_keys=True);stream.write('\n')
        stream.flush();os.fsync(stream.fileno())
    os.replace(temporary,path)


def metadata(signatures):
    return {name:dict(parameters=row[0],result=row[1],effects=row[2],call_sites=row[3])
            for name,row in signatures.items()}


def declaration_checks(source,declaration,wire):
    assert declaration['schema']=='heptakernel.disk-init-prepared-shared-vm-coordinator-v1.abi.v1'
    assert wire['schema']=='heptakernel.disk-init-prepared-shared-vm-coordinator-v1.contract.v1'
    assert declaration['source']==wire['source']==str(SOURCE.relative_to(ROOT))
    assert declaration['source_sha256']==wire['source_sha256']==sha(source)
    assert declaration['profile']==vm_contract.PROFILE=='hepta.hia.program.vmviews.v1'
    assert declaration['exports']==wire['exports']==EXPORTS
    assert declaration['parameters']==['readbuf','readbuf','mutbuf']
    assert declaration['root_bytes']==[12288,12288,40960]
    assert declaration['result']=='u64' and declaration['machine_argument_words']==6
    assert declaration['effects']==['privilege','read','write','trap']
    header=('hia-asm.v1 '+vm_contract.PROFILE+' selfhost_elf\nexports('+','.join(EXPORTS.values())+')\n').encode()
    assert source.startswith(header)
    imports={name.decode() for name in re.findall(rb'^import (\w+)\(',source,re.M)}
    assert imports==set(IMPORT_SIGNATURES)
    for name,signature in IMPORT_SIGNATURES.items():
        calls=len(re.findall(rb'"function"\s*:\s*"'+re.escape(name.encode())+rb'"',source))
        assert calls==signature[3],(name,calls)
    declared=declaration['metadata']
    assert declared['imports']==metadata(IMPORT_SIGNATURES)
    assert declared['exports']==metadata(EXPORT_SIGNATURES)
    assert (declared['section'],declared['magic'],declared['contract'],
            declared['record_bytes'],declared['records'],declared['external_calls'])==(
                '.hia.vabi','HIAVMW01',3,320,14,19)
    assert len(imports)==11 and sum(row[3] for row in IMPORT_SIGNATURES.values())==19
    assert {name for name,row in IMPORT_SIGNATURES.items() if row[2]&16}==set(vm_contract.TERMINALS)
    for name,row in vm_contract.TERMINALS.items():assert IMPORT_SIGNATURES[name][:3]==tuple(row)
    assert declaration['source_lineage']['full_source_inverse']==dict(checked=True,
        restored_bytes=194048,restored_sha256='34374d2c10796fd8090998484b062b99cdb248922be7c58d4558a8c0da7e55ba')
    return dict(profile=declaration['profile'],exports=EXPORTS,metadata=declared,
                root_bytes=declaration['root_bytes'],machine_argument_words=6,
                complete_original_source_inverse=True)


def source_binding():
    for name,digest in PINS.items():assert sha((ROOT/name).read_bytes())==digest,name
    source,abi,wire=author.compose()
    assert (SOURCE.read_bytes(),ABI.read_bytes(),WIRE.read_bytes())==(source,abi,wire)
    checked=declaration_checks(source,json.loads(abi),json.loads(wire))
    return dict(files={name:identity(ROOT/name) for name in PINS},
                inputs={name:identity(ROOT/name) for name in (*author.PINS,*author.CAPTURE_PINS)},
                declaration=checked,source_and_contract_bytes_reproduced=True)


def source_paths():
    paths=set(vm_compiler.input_paths())|{ROOT/name for name in PINS}
    paths|={ROOT/name for name in (*author.PINS,*author.CAPTURE_PINS)}
    paths|={BUILDER,TEST,DOC,ROOT/'tests/test_disk_init_prepared_shared_vm_coordinator_v1_source.py'}
    pending=[path for path in paths if path.suffix=='.py'];seen=set()
    while pending:
        path=pending.pop()
        assert not path.is_symlink() and path.resolve().is_relative_to(ROOT)
        path=path.resolve()
        if path in seen:continue
        assert path.is_file(),str(path)
        seen.add(path)
        for node in ast.walk(ast.parse(path.read_bytes(),filename=str(path))):
            names=[]
            if isinstance(node,ast.Import):names=[alias.name for alias in node.names]
            elif isinstance(node,ast.ImportFrom) and node.module:
                names=[node.module,*(node.module+'.'+alias.name for alias in node.names)]
            for name in names:
                suffix=Path(*name.split('.')).with_suffix('.py')
                for candidate in (ROOT/suffix,ROOT/'tools'/suffix,ROOT/'tests'/suffix):
                    if candidate.is_file():pending.append(candidate)
    result=paths|seen
    assert all(path.is_file() and not path.is_symlink() and path.resolve().is_relative_to(ROOT) for path in result)
    return sorted(result)


def compile_caller(output,compiler,source,result,report):
    directory=Path(output)/'objects';directory.mkdir()
    source_path=directory/'prepared-shared-vm-coordinator-v1.hepta'
    source_path.write_bytes(source)
    runs=[]
    for index in range(2):
        stdout=directory/f'compile-{index}.stdout';stderr=directory/f'compile-{index}.stderr'
        row=dict(index=index,state='attempted',argv=[str(compiler)],environment={'PATH':''},
                 source_sha256=sha(source),timeout_seconds=60,process_group_inherited=True,
                 compiler_entry_proved=False)
        result['compile_attempts'].append(row);write_json(report,result)
        try:
            completed=subprocess.run([str(compiler)],input=source,env={'PATH':''},
                capture_output=True,timeout=60)
        except subprocess.TimeoutExpired as error:
            stdout.write_bytes(error.stdout or b'');stderr.write_bytes(error.stderr or b'')
            row.update(state='timeout',stdout=identity(stdout),stderr=identity(stderr),
                       normal_exit_observed=False)
            write_json(report,result)
            raise
        except BaseException as error:
            row.update(state='launch_or_wait_exception',error=repr(error),normal_exit_observed=False)
            write_json(report,result)
            raise
        stdout.write_bytes(completed.stdout);stderr.write_bytes(completed.stderr)
        row.update(state='returned',returncode=completed.returncode,
                   stdout=identity(stdout),stderr=identity(stderr),normal_exit_observed=completed.returncode>=0)
        write_json(report,result)
        assert completed.returncode==0,(index,completed.returncode)
        assert not completed.stderr,(index,'compiler diagnostics retained in stderr')
        assert completed.stdout[:7]==b'\x7fELF\x02\x01\x01'
        observed=vm_contract.inspect_object(completed.stdout,imports=IMPORT_SIGNATURES,exports=EXPORT_SIGNATURES)
        assert len(observed['records'])==14 and len(observed['relocations'])==19
        runs.append(completed.stdout)
    assert runs[0]==runs[1],'empty-PATH compiler outputs differ'
    object_path=directory/'prepared-shared-vm-coordinator-v1.o';object_path.write_bytes(runs[0])
    observed=vm_contract.inspect_object(runs[0],imports=IMPORT_SIGNATURES,exports=EXPORT_SIGNATURES)
    return dict(object=identity(object_path),source=identity(source_path),contract=observed,
                empty_PATH_identical_compiles=2,
                unresolved_imports=sorted(row['name'] for row in observed['records'] if row['kind']==1))


def build(output,vm_views_compiler_dir):
    output=Path(output).resolve();profile=Path(vm_views_compiler_dir).resolve()
    assert not output.is_relative_to(profile) and not profile.is_relative_to(output)
    output.mkdir(parents=True,exist_ok=False);report=output/'report.json'
    result=dict(schema=SCHEMA,status='COMPILING',output=str(output),scope=dict(SCOPE),
                expected=dict(vm_objects=1,vm_records=14,external_call_relocations=19),
                compile_attempts=[],subject_compiler_invocations=None,
                subject_compiler_count_scope='Unknown until both recorded subprocess returns are verified.',
                observed=None)
    write_json(report,result)
    try:
        result['binding']=source_binding()
        sources={str(path.relative_to(ROOT)):identity(path) for path in source_paths()}
        result['source_inputs']=sources
        for name,row in sources.items():
            target=output/'inputs'/name;target.parent.mkdir(parents=True,exist_ok=True)
            raw=(ROOT/name).read_bytes()
            assert len(raw)==row['bytes'] and sha(raw)==row['sha256']
            target.write_bytes(raw);target.chmod(row['mode'])
        original_qualification=vm_compiler.validate_compiler(profile)
        profile_inputs=tree_inventory(profile);snapshot=output/'toolchain'/'vm-views-profile'
        copy_tree(profile,snapshot,profile_inputs)
        snapshot_qualification=vm_compiler.validate_compiler(snapshot)
        assert {k:v for k,v in original_qualification.items() if k!='directory'}=={
            k:v for k,v in snapshot_qualification.items() if k!='directory'}
        compiler=snapshot/'compiler-rebuilt-2';compiler_identity=identity(compiler)
        assert (compiler_identity['sha256'],compiler_identity['bytes'])==(COMPILER_SHA,COMPILER_BYTES)
        assert os.access(compiler,os.X_OK)
        result['toolchain']=dict(original_profile=str(profile),snapshot_profile=str(snapshot),
            original_qualification=original_qualification,snapshot_qualification=snapshot_qualification,
            files=profile_inputs,compiler=compiler_identity,complete_profile_bytes_copied=True)
        write_json(report,result)
        result['caller']=compile_caller(output,compiler,SOURCE.read_bytes(),result,report)
        result.update(status='COMPILED_STATIC',subject_compiler_invocations=2,
            subject_compiler_count_scope='Two recorded compiler subprocesses returned exit zero.',
            observed=dict(vm_objects=1,vm_records=14,external_call_relocations=19),
            structural_vm_metadata_bound=True)
        result['artifacts']={name:row for name,row in tree_inventory(output).items() if name!='report.json'}
        verify(result)
    except BaseException as error:
        result.update(status='FAIL',error=repr(error),subject_compiler_invocations=None)
        result['subject_compiler_count_scope']='Use compile_attempts and saved streams; no completed total is asserted.'
        raise
    finally:write_json(report,result)
    return result


def verify(result):
    assert result['schema']==SCHEMA and result['status']=='COMPILED_STATIC'
    assert result['scope']==SCOPE
    assert result['expected']==result['observed']==dict(vm_objects=1,vm_records=14,external_call_relocations=19)
    assert result['structural_vm_metadata_bound'] is True
    output=Path(result['output'])
    assert result['binding']==source_binding()
    expected_paths={str(path.relative_to(ROOT)) for path in source_paths()}
    assert set(result['source_inputs'])==expected_paths
    for name,row in result['source_inputs'].items():
        assert identity(ROOT/name)==row
        assert relative_identity(identity(output/'inputs'/name))==relative_identity(row)
    toolchain=result['toolchain']
    profile=Path(toolchain['original_profile']);snapshot=output/'toolchain'/'vm-views-profile'
    assert Path(toolchain['snapshot_profile'])==snapshot
    assert vm_compiler.validate_compiler(profile)==toolchain['original_qualification']
    assert vm_compiler.validate_compiler(snapshot)==toolchain['snapshot_qualification']
    assert tree_inventory(profile)==tree_inventory(snapshot)==toolchain['files']
    assert toolchain['complete_profile_bytes_copied'] is True
    compiler=identity(snapshot/'compiler-rebuilt-2')
    assert compiler==toolchain['compiler']
    assert (compiler['sha256'],compiler['bytes'])==(COMPILER_SHA,COMPILER_BYTES)
    assert os.access(compiler['path'],os.X_OK)
    caller=result['caller'];object_path=output/'objects'/'prepared-shared-vm-coordinator-v1.o'
    source_path=object_path.with_suffix('.hepta')
    assert caller['object']==identity(object_path) and caller['source']==identity(source_path)
    raw=object_path.read_bytes();source=source_path.read_bytes()
    assert source==SOURCE.read_bytes() and sha(source)==PINS[str(SOURCE.relative_to(ROOT))]
    observed=vm_contract.inspect_object(raw,imports=IMPORT_SIGNATURES,exports=EXPORT_SIGNATURES)
    assert observed==caller['contract']
    assert len(observed['records'])==14 and len(observed['relocations'])==19
    assert caller['unresolved_imports']==sorted(IMPORT_SIGNATURES)
    assert caller['empty_PATH_identical_compiles']==2
    assert result['subject_compiler_invocations']==2
    assert len(result['compile_attempts'])==2
    for index,row in enumerate(result['compile_attempts']):
        assert (row['index'],row['state'],row['returncode'],row['normal_exit_observed'])==(index,'returned',0,True)
        assert row['argv']==[compiler['path']] and row['environment']=={'PATH':''}
        assert row['source_sha256']==sha(source) and row['timeout_seconds']==60
        assert row['process_group_inherited'] is True and row['compiler_entry_proved'] is False
        for stream in ('stdout','stderr'):
            expected=output/'objects'/f'compile-{index}.{stream}'
            assert row[stream]==identity(expected)
        assert Path(row['stdout']['path']).read_bytes()==raw
        assert row['stderr']['bytes']==0
    artifacts={name:row for name,row in tree_inventory(output).items() if name!='report.json'}
    assert artifacts==result['artifacts']
    return result


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    mode=parser.add_mutually_exclusive_group()
    mode.add_argument('--check-source',action='store_true')
    mode.add_argument('--verify-report',type=Path)
    parser.add_argument('--output',type=Path)
    parser.add_argument('--vm-views-compiler-dir',type=Path)
    args=parser.parse_args()
    if args.check_source:
        assert args.output is None and args.vm_views_compiler_dir is None
        bound=source_binding()
        print(json.dumps(dict(status='SOURCE_BINDING_PASS',source=bound['files'][str(SOURCE.relative_to(ROOT))],
            expected_vm_records=14,expected_external_relocations=19,subject_compiler_invocations=0,
            subject_native_calls=0,privileged_executions=0,guest_executions=0)))
        return
    if args.verify_report:
        assert args.output is None and args.vm_views_compiler_dir is None
        before=identity(args.verify_report);result=json.loads(args.verify_report.read_bytes())
        verify(result);assert identity(args.verify_report)==before
        print(json.dumps(dict(status='SAVED_STATIC_BINDING_PASS',report=before,
            vm_object=result['caller']['object'],compiler_invocations_for_replay=0,
            subject_native_calls=0,privileged_executions=0,guest_executions=0)))
        return
    if args.output is None or args.vm_views_compiler_dir is None:
        parser.error('building requires --output and --vm-views-compiler-dir')
    result=build(args.output,args.vm_views_compiler_dir)
    print(json.dumps(dict(status=result['status'],output=result['output'],observed=result['observed'],
        subject_compiler_invocations=result['subject_compiler_invocations'],
        subject_native_calls=0,privileged_executions=0,guest_executions=0)))


if __name__=='__main__':main()
