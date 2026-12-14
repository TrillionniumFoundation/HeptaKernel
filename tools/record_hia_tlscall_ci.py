#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Retain and reread one fresh TLS-call producer campaign without subject calls."""
from __future__ import annotations
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('TLS-call CI receipt requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import bootstrap_hia_tlscall as producer
import test_hia_tlscall_transport as qualifier

sha=lambda raw:hashlib.sha256(raw).hexdigest()
identity=qualifier.identity
write_json=qualifier.write_json


def verify_campaign(directory):
    report=json.loads((directory/'report.json').read_bytes())
    candidate_bytes=(directory/'candidate-lock.json').read_bytes()
    candidate=json.loads(candidate_bytes)
    assert report['schema']=='heptakernel.hia-tlscall-bootstrap.v1' and report['status']=='PASS'
    assert candidate['schema']=='heptakernel.hia-tlscall-toolchain-lock.v1'
    assert candidate['instruction_limits']==dict(old_payload=8192,new_payload=8192,old_compiler=10000,new_compiler=11000)
    frozen=producer.identities()
    assert frozen==report['source_inputs']
    assert producer.identity_digest(frozen)==report['source_inputs_sha256']==candidate['source_inputs_sha256']
    assert candidate['preserved_inputs']=={name:frozen[name] for name in producer.PRESERVED}
    assert report['source_and_producers_reread_unchanged'] and report['private_layout_unchanged']
    assert report['old_profile_locks_unchanged']
    assert producer.artifacts(directory)==report['artifacts']
    for name in ('compiler-seed','compiler','compiler-rebuilt-1','compiler-rebuilt-2'):
        row=identity(directory/name)
        assert (row['bytes'],row['sha256'])==(candidate['compiler_bytes'],candidate['compiler_sha256'])
    for name in ('compiler-seed','compiler-rebuilt'):
        row=identity(directory/'bridge'/name)
        assert (row['bytes'],row['sha256'])==(candidate['bridge_compiler_bytes'],candidate['bridge_compiler_sha256'])
    assert report['compiler_sha256']==candidate['compiler_sha256']
    assert len(report['bridge_stages'])==2 and len(report['stages'])==4
    assert report['bridge_successor_rebuilds']==1 and report['both_bridge_executables_byte_identical']
    assert report['native_successor_rebuilds']==3 and report['all_four_native_executables_byte_identical']
    assert all(row['exit']==0 and row['empty_path'] for row in report['bridge_stages']+report['stages'])
    qualified=json.loads((directory/'qualification/report.json').read_bytes())
    assert qualified==report['qualification']
    assert qualifier.inventory(directory/'qualification')==qualified['artifact_files']
    stable=qualifier.stable_summary(qualified)
    assert stable==candidate['qualification']
    assert producer.identity_digest(stable)==candidate['qualification_sha256']==report['qualification_sha256']
    assert qualified['normal_host_transport_qualified'] and not qualified['runtime_qualified']
    assert qualified['transport']['native_caller_entries']==84
    assert qualified['transport']['arithmetic_double_entries']==252
    assert qualified['transport']['ordinary_copy_entries']==84
    assert qualified['transport']['complete_root_bytes_compared']==86016
    assert qualified['transport']['guard_bytes_compared']==10752
    assert qualified['transport']['actual_privileged_terminal_calls']==qualified['transport']['guest_executions']==0
    assert qualified['old_profile_objects_byte_identical']==len(qualified['old_profile_objects'])
    assert qualified['old_profile_refusals_equal']==len(qualified['old_profile_refusals'])
    assert qualified['source_refusals_count']==len(qualified['source_refusals'])
    assert qualified['old_disjoint_self_reproduced'] and qualified['tools_reread_unchanged']
    assert qualified['real_privileged_provider_objects_loaded']==qualified['source_refusals_executed_as_native_subjects']==0
    assert qualified['modified_machine_code_executions']==qualified['invalid_or_protected_memory_probes']==0
    assert producer.disjoint.validate_upstream(Path(report['upstream']['path']))==report['upstream']
    dirs=report['producer_directories']
    assert producer.kernel.validate_compiler(Path(dirs['kernel']))==report['producer_qualifications']['kernel']
    assert producer.disjoint.validate_compiler(Path(dirs['disjoint']))==report['producer_qualifications']['disjoint']
    assert {name:identity(row['path']) for name,row in report['tools'].items()}==report['tools']
    if report['released']:
        release=producer.validate_compiler(directory)
        assert candidate==json.loads(producer.LOCK.read_bytes())
    else:
        assert not producer.LOCK.exists(),'candidate mode cannot bypass an existing released lock'
        release=None
    return report,candidate,candidate_bytes,qualified,release


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('compiler-dir','kernel-checkout','author-checkout','environment-dir','output'):
        parser.add_argument('--'+name,type=Path,required=True)
    args=parser.parse_args()
    for name in ('compiler_dir','kernel_checkout','author_checkout','environment_dir','output'):
        setattr(args,name,getattr(args,name).resolve())
    output=args.output
    output.mkdir(parents=True,exist_ok=False)
    commands=[]
    def git(root,*arguments):
        command=['git','-C',str(root),*arguments]
        result=subprocess.run(command,capture_output=True,timeout=60)
        index=len(commands)
        target=output/'git-commands'
        target.mkdir(exist_ok=True)
        (target/(str(index)+'.stdout')).write_bytes(result.stdout)
        (target/(str(index)+'.stderr')).write_bytes(result.stderr)
        row=dict(command=command,returncode=result.returncode,
            stdout=identity(target/(str(index)+'.stdout')),stderr=identity(target/(str(index)+'.stderr')))
        commands.append(row)
        write_json(target/'commands.json',commands)
        assert result.returncode==0,row
        return result.stdout
    report,candidate,candidate_bytes,qualified,release=verify_campaign(args.compiler_dir)
    source=git(ROOT,'rev-parse','HEAD').decode().strip()
    assert source==os.environ['GITHUB_SHA']
    checkouts={
        'project':(ROOT,source),
        'upstream-kernel':(args.kernel_checkout,'565ee9bb13c06e6aaf748611747617379b76c4c2'),
        'upstream-author':(args.author_checkout,'f33d8da316de8fdf27b504371f1a5310997ff548')}
    checkout_rows={}
    inputs={}
    for repository,(root,expected) in checkouts.items():
        actual=git(root,'rev-parse','HEAD').decode().strip()
        assert actual==expected
        tree=git(root,'rev-parse','HEAD^{tree}').decode().strip()
        assert git(root,'status','--porcelain','--untracked-files=all')==b''
        assert git(root,'diff','--exit-code')==b''
        tree_bytes=git(root,'ls-tree','-r','-z','HEAD')
        entries={}
        for row in tree_bytes.split(b'\0'):
            if not row:
                continue
            metadata,path=row.split(b'\t',1)
            mode,kind,oid=metadata.decode().split()
            if kind=='blob':
                entries[path.decode()]=dict(mode=mode,git_blob=oid)
        if repository=='project':
            names=sorted(report['source_inputs'])
        else:
            names=sorted(path for path in entries if (root/path).is_file())
            assert names and 'examples/hia_bootstrap/selfhost.hepta' in names
            assert any(name.endswith('.py') for name in names)
        for name in names:
            path=root/name
            raw=path.read_bytes()
            blob=hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()
            assert entries[name]['git_blob']==blob
            if repository=='project':
                assert sha(raw)==report['source_inputs'][name]
            target=output/'inputs'/repository/name
            target.parent.mkdir(parents=True,exist_ok=True)
            target.write_bytes(raw)
            target.chmod(int(entries[name]['mode'],8)&0o777)
            assert target.read_bytes()==raw
            inputs[repository+'/'+name]=dict(repository=repository,path=name,original_path=str(path),
                snapshot_path=str(target),bytes=len(raw),sha256=sha(raw),git_blob=blob,mode=entries[name]['mode'])
        checkout_rows[repository]=dict(path=str(root),commit=actual,tree=tree,
            materialized_source_files=len(names),strict_git_status_empty=True)
    phases={'environment':args.environment_dir,'original_kernel_bootstrap':Path(report['producer_directories']['kernel']),
        'original_disjoint_bootstrap':Path(report['producer_directories']['disjoint']),
        'tls_call_producer':args.compiler_dir}
    complete={}
    counts={}
    for phase,directory in phases.items():
        assert directory.is_dir()
        phase_rows={str(path.relative_to(directory)):identity(path)
                    for path in sorted(directory.rglob('*')) if path.is_file()}
        assert phase_rows
        counts[phase]=len(phase_rows)
        for name,row in phase_rows.items():
            complete[phase+'/'+name]=row
    for name,row in inputs.items():
        assert identity(row['original_path'])['sha256']==row['sha256']
        assert Path(row['snapshot_path']).read_bytes()==Path(row['original_path']).read_bytes()
    for repository,(root,expected) in checkouts.items():
        assert git(root,'rev-parse','HEAD').decode().strip()==expected
        assert git(root,'status','--porcelain','--untracked-files=all')==b''
    for name,row in complete.items():
        assert identity(row['path'])==row,name
    # The receipt itself invokes no compiler, host subject or emulator.
    inventory_path=output/'artifacts.json'
    write_json(inventory_path,complete)
    receipt=dict(schema='heptakernel.hia-tlscall-normal-ci.v1',status='PASS',source_commit=source,
        source_tree=checkout_rows['project']['tree'],released=report['released'],release_validation=release,
        producer_report=identity(args.compiler_dir/'report.json'),
        qualification_report=identity(args.compiler_dir/'qualification/report.json'),
        candidate_lock=identity(args.compiler_dir/'candidate-lock.json'),
        candidate_lock_utf8=candidate_bytes.decode(),compiler_sha256=candidate['compiler_sha256'],
        compiler_bytes=candidate['compiler_bytes'],authoring_shape=report['authoring_shape'],
        bridge_authoring_shape=report['bridge_authoring_shape'],private_layout=report['private_layout'],
        original_locks_preserved=len(candidate['preserved_inputs']),
        source_inputs=inputs,source_inputs_reread=len(inputs),checkouts=checkout_rows,
        phase_directory_file_counts=counts,artifact_files_reread=len(complete),
        complete_retained_inventories=complete,collection_inventory=identity(inventory_path),
        normal_host_transport=qualified['transport'],probe=qualified['probe'],
        stack=qualified['linked_graph']['stack'],old_profile_objects_byte_identical=qualified['old_profile_objects_byte_identical'],
        old_profile_refusals_equal=qualified['old_profile_refusals_equal'],
        source_refusals_count=qualified['source_refusals_count'],old_disjoint_self_reproduced=True,
        native_bridge_executables=2,byte_identical_full_native_executables=4,
        new_native_caller_entries=84,new_arithmetic_double_entries=252,new_ordinary_copy_entries=84,
        actual_privileged_terminal_calls=0,real_privileged_provider_objects_loaded=0,
        new_guest_executions=0,additional_compiler_invocations_during_receipt=0,
        additional_subject_calls_during_receipt=0,additional_guest_executions_during_receipt=0,
        original_kernel_bootstrap_counts_kept_separate=True,historical_calls_added=False,
        normal_host_transport_qualified=True,native_mixed_prelink_gate_qualified=False,
        actual_physical_ownership_proved=False,runtime_qualified=False,
        default_syscall_158_integrated=False,full_hia_rewrite_complete=False,full_linux_acceptance='HOLD',
        invalid_or_protected_memory_probes=0,modified_machine_code_executions=0,
        strict_git_status_empty=True,git_commands=commands)
    write_json(output/'report.json',receipt)
    print('HIA_TLSCALL_NORMAL_CI_RECEIPT_BEGIN')
    print(json.dumps(receipt,sort_keys=True))
    print('HIA_TLSCALL_NORMAL_CI_RECEIPT_END')


if __name__=='__main__':
    main()
