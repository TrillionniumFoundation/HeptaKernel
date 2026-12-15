#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Seal the normal CPL3 TLS subset after complete, unchanged static admission.

This recorder only rereads existing reports, images, dumps, source and tools.
It does not start a compiler, load a provider, boot a machine or change a ref.
"""
from __future__ import annotations
import argparse,hashlib,json,os,shutil,subprocess,sys,tarfile
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('TLS owner normal CI recording requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import archive_qualified_qemu as emulator
import build_disk_init_tls_owner_runtime as runtime
import test_disk_init_tls_owner_runtime as normal
identity,sha=runtime.identity,runtime.sha
SCHEMA='heptakernel.disk-init-tls-owner-normal-ci.v1'
WORKFLOW=ROOT/'.github/workflows/native-hia-tls-owner-runtime-normal.yml'
DOC=ROOT/'docs/native-disk-init-tls-owner-normal-ci.md'


def write_json(path,value):
    Path(path).write_text(json.dumps(value,indent=2,sort_keys=True)+'\n')


def source_paths():
    return set(normal.source_paths())|{Path(__file__).resolve(),WORKFLOW,DOC,
        Path(emulator.__file__).resolve()}


def run_git(git,root,*args):
    result=subprocess.run([str(git),'-C',str(root),*args],capture_output=True,
        env={**os.environ,'LC_ALL':'C'},timeout=120)
    assert result.returncode==0,(args,result.returncode,result.stderr)
    return result.stdout


def bind_sources(output,git,expected):
    roots=[
        ('core',ROOT/'.toolchain/hepta-core','f33d8da316de8fdf27b504371f1a5310997ff548'),
        ('kernel',ROOT/'.toolchain/hepta-kernel','565ee9bb13c06e6aaf748611747617379b76c4c2'),
        ('seed',ROOT/'.toolchain/tls-runtime-seed-source','186f95939a37f129497d0369aee9e545f5a87870'),
        ('project',ROOT,os.environ['GITHUB_SHA'])]
    revisions,trees={},{}
    for name,root,pin in roots:
        actual=run_git(git,root,'rev-parse','HEAD').strip().decode()
        assert actual==pin,(name,actual,pin)
        dirty=run_git(git,root,'status','--porcelain','--untracked-files=all')
        (output/(name+'-status.txt')).write_bytes(dirty)
        assert not dirty,(name,dirty.decode(errors='replace'))
        rows={}
        for entry in run_git(git,root,'ls-tree','-rz','--full-tree','HEAD').split(b'\0'):
            if not entry:continue
            header,path=entry.split(b'\t',1);mode,kind,digest=header.split()
            if kind==b'blob':
                rows[path.decode()]=dict(mode=mode.decode(),git_blob=digest.decode())
        trees[name]=rows
        revisions[name]=dict(path=str(root),commit=pin,strict_clean=True)
    current={str(path.relative_to(ROOT)):path for path in source_paths()}
    assert set(current)==set(expected),(sorted(set(current)-set(expected)),sorted(set(expected)-set(current)))
    bound={}
    for relative,path in sorted(current.items()):
        assert identity(path)==expected[relative]
        raw=path.read_bytes()
        candidates=[row for row in roots if path.is_relative_to(row[1])]
        assert candidates
        name,root,pin=candidates[0];local=str(path.relative_to(root))
        blob=hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()
        assert trees[name][local]['mode'] in ('100644','100755')
        assert trees[name][local]['git_blob']==blob,(name,local)
        bound[relative]=dict(identity=identity(path),repository=name,revision=pin,
            repository_path=local,git_blob=blob,git_mode=trees[name][local]['mode'])
    result=dict(source_commit=os.environ['GITHUB_SHA'],revisions=revisions,inputs=bound)
    target=output/'source-binding.json';write_json(target,result)
    assert json.loads(target.read_bytes())==result
    return result,identity(target)


def verify_inventory(output,manifest_path,excluded):
    output=Path(output);manifest_path=Path(manifest_path)
    records=json.loads(manifest_path.read_bytes())
    current={str(path.relative_to(output)):path for path in output.rglob('*')
             if path.is_file() and path not in excluded}
    assert set(current)==set(records)
    for relative,path in current.items():
        assert not path.is_symlink()
        assert identity(path)==records[relative],relative
    return len(records)


def emulator_binding(output):
    output=Path(output).resolve()
    receipt_path=output/'receipt.json';receipt=json.loads(receipt_path.read_bytes())
    assert receipt['status']=='PASS' and receipt['guest_executions']==0
    assert receipt['qemu_sha256']==emulator.QEMU_SHA256
    assert receipt['portable_version_matches'] and receipt['original_sources_reread']
    initializations=receipt['portable_machine_initializations']
    assert len(initializations)==2
    assert [row['machine'] for row in initializations]==['pc','q35']
    assert all(row['returncode']==0 and row['cpu_paused'] and row['guest_executions']==0
               for row in initializations)
    root=output/'runtime';manifest_path=root/'manifest.json'
    manifest=json.loads(manifest_path.read_bytes())
    assert manifest['schema']=='heptakernel.qualified-qemu-runtime.v1'
    assert manifest['qemu_sha256']==emulator.QEMU_SHA256
    assert sha(manifest_path.read_bytes())==receipt['manifest_sha256']
    assert manifest['builder_sha256']==sha(Path(emulator.__file__).read_bytes())
    assert manifest['guest_executions']==0
    assert manifest['downloads'] is manifest['system_files_modified'] is False
    wrapper=root/'run-qemu'
    assert wrapper.read_text()==emulator.WRAPPER
    assert sha(wrapper.read_bytes())==manifest['wrapper_sha256']
    names=[row['path'] for row in manifest['files']]
    assert len(names)==len(set(names))==receipt['files']
    assert set(names)=={str(path.relative_to(root)) for path in root.rglob('*')
                       if path.is_file() and path not in (manifest_path,wrapper)}
    for row in manifest['files']:
        path=root/row['path']
        assert path.resolve().is_relative_to(root) and not path.is_symlink()
        raw=path.read_bytes()
        assert len(raw)==row['bytes'] and sha(raw)==row['sha256']
        assert path.stat().st_mode&0o777==row['mode']
    binary=root/manifest['binary']
    assert sha(binary.read_bytes())==emulator.QEMU_SHA256
    archive=output/receipt['archive']
    assert archive.parent==output and archive.name=='qualified-qemu-runtime.tar.gz'
    assert len(archive.read_bytes())==receipt['bytes'] and sha(archive.read_bytes())==receipt['sha256']
    with tarfile.open(archive,'r:gz') as packed:
        members=packed.getmembers()
        assert len({member.name for member in members})==len(members)
        assert all(member.isfile() or member.isdir() for member in members)
        regular={member.name:member for member in members if member.isfile()}
        expected={str(path.relative_to(output)):path for path in root.rglob('*') if path.is_file()}
        assert set(regular)==set(expected)
        for name,path in expected.items():
            member=regular[name];stream=packed.extractfile(member)
            assert stream is not None and stream.read()==path.read_bytes()
    return dict(receipt=identity(receipt_path),manifest=identity(manifest_path),
        archive=identity(archive),binary=identity(binary),wrapper=identity(wrapper),
        package_owned_files=receipt['files'],complete_archive_members_reread=True,
        paused_emulator_initializations=2,guest_execution_credit=0)


def static_binding(path,host,bound):
    path=Path(path).resolve();ci=json.loads(path.read_bytes())
    assert ci['schema']=='heptakernel.disk-init-tls-owner-runtime-static-ci.v1'
    assert ci['status']=='STATIC_GATES_PASSED_RUNTIME_HOLD'
    assert ci['source_commit']==os.environ['GITHUB_SHA']
    assert ci['runtime_report']==host['runtime_report']
    assert ci['images']['image']==host['runtime_image']
    assert (ci['native_objects'],ci['preserved_original_objects'],ci['top_level_call_sites'])==(103,102,31)
    assert (ci['preserved_tls_call_sites'],ci['preserved_original_call_sites'],
            ci['retained_control_bindings'])==(30,27,30)
    assert ci['complete_103_syscall_IF_exclusion_bound'] and ci['timer_publication_bound']
    assert ci['ordinary_compiler_and_gate_counts_are_not_runtime_calls']
    assert ci['runtime_subject_calls']==ci['privileged_host_executions']==ci['guest_boots']==0
    assert ci['runtime_qualified'] is ci['default158_qualified'] is False
    assert ci['original_runtime_matrix_executed_by_this_job'] is False
    assert ci['full_linux_acceptance']=='HOLD'
    assert ci['tlscall_release']['released']
    gate=ci['mixed_gate_admission']
    assert (gate['objects'],gate['typed_records'],gate['external_relocations'])==(7,17,8)
    assert (gate['ordinary_entries'],gate['positive_admissions'],gate['inert_data_refusals'])==(31,2,29)
    assert gate['original_raw_reference_bound'] and not gate['provider_objects_loaded']
    native=json.loads(Path(host['runtime_report']['path']).read_bytes())
    assert native['status']=='STATIC_BUILT'
    assert native['source_inputs'].keys()<=host['source_inputs'].keys()
    for key,value in native['source_inputs'].items():assert host['source_inputs'][key]==value
    assert ci['native_report']==native['native_report']
    assert ci['link_report']==native['link_report']
    assert ci['physical_report']==native['physical_report']
    assert ci['mixed_prelink_report']==native['native_mixed_prelink_report']
    assert ci['images']=={name:native['executable'][name] for name in ('linked','image')}
    for name,extent in (('boot',65536),('fault',16384),('syscall',262144),('irq',262144)):
        proof=native['static_bindings'][name+'_stack_proof']
        assert proof['native_regions']==103 and proof['configured_stack_bytes']==extent
        assert (proof['minimum_capacity_multiple'],proof['additional_reserve_bytes'])==(3,4096)
        assert proof['required_stack_bytes']==3*proof['maximum_stack_bytes']+4096<=extent
        expected={field:proof[field] for field in ('schema','maximum_stack_bytes',
            'required_stack_bytes','configured_stack_bytes','minimum_capacity_multiple','additional_reserve_bytes')}
        assert ci['whole_image_stack_proofs'][name]==expected
    source_path=Path(ci['source_binding']['path'])
    assert identity(source_path)==ci['source_binding']
    sources=json.loads(source_path.read_bytes())
    assert sources['source_commit']==os.environ['GITHUB_SHA']
    assert sources['revisions']==bound['revisions']
    assert len(sources['inputs'])==ci['source_inputs']
    assert set(sources['inputs'])==set(native['source_inputs'])
    for relative,row in sources['inputs'].items():
        expected=bound['inputs'][relative]
        for key,value in row.items():assert expected[key]==value,(relative,key)
    output=path.parent.parent
    assert path==output/'ci/report.json'
    manifest=output/'ci/artifact-manifest.json'
    assert identity(manifest)==ci['artifact_manifest']
    count=verify_inventory(output,manifest,{path,manifest})
    assert count==ci['artifacts']
    return dict(ci_report=identity(path),source_binding=ci['source_binding'],
        artifact_manifest=ci['artifact_manifest'],source_inputs=ci['source_inputs'],
        artifacts=count,native_objects=103,preserved_original_objects=102,
        top_level_native_call_sites=31,complete_four_stack_proofs=ci['whole_image_stack_proofs'],
        actual_mixed_gate_entries=31,mixed_gate_counts_are_not_syscalls=True,
        original_runtime_matrix_execution_credit=False,
        source_only_gate_blocker_reclassified_only_by_separate_normal_report=True)


def complete_inventory(roots):
    records={}
    for label,root in roots:
        root=Path(root).resolve()
        for path in sorted(root.rglob('*')):
            assert not path.is_symlink(),path
            if path.is_file():records[label+'/'+str(path.relative_to(root))]=identity(path)
    return records


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--normal-report',type=Path,required=True)
    parser.add_argument('--static-ci-report',type=Path,required=True)
    parser.add_argument('--emulator-output',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args()
    normal_path=args.normal_report.resolve();static_path=args.static_ci_report.resolve()
    output=args.output.resolve();output.mkdir(parents=True,exist_ok=False)
    emulator_output=args.emulator_output.resolve()
    roots=[('normal',normal_path.parent),('static',static_path.parent.parent),
           ('emulator',emulator_output)]
    assert all(not output.is_relative_to(root) and not root.is_relative_to(output)
               for _,root in roots)
    assert all(left==right or not left.is_relative_to(right)
               for _,left in roots for _,right in roots)
    original_normal=normal_path.read_bytes();original_static=static_path.read_bytes()
    host=normal.verify(normal_path)
    assert host['status']=='PASS'
    assert host['normal_cpl3_subset_qualified'] and host['nonzero_user_gs_timer_normal_subset_qualified']
    assert host['runtime_qualified'] is host['default158_qualified'] is False
    for name,value in normal.scope().items():assert host[name]==value
    assert host['new_native_compiler_invocations']==0
    assert host['replay_additional_guest_boots']==host['replay_additional_subject_calls']==0
    assert (host['guest_boots'],host['actual_cpl3_snapshots'],host['actual_syscall_returns'],
        host['actual_tls_invocations'],host['actual_set_requests'],host['actual_get_requests'],
        host['actual_legacy_getpid_requests'])==(4,8,84,72,32,40,12)
    assert host['additional_idle_irqs']>=32 and host['actual_nonzero_gs_workload_irqs']>=8
    assert (host['whole_data_bytes_compared'],host['whole_stack_bytes_compared'],
            host['whole_copy_bytes_compared'],host['whole_owner_bytes_compared'])==(131072,32768,32768,8192)
    assert host['whole_kernel_readonly_bytes_compared']>0
    assert host['normal_recorded_faults']==0
    assert host['actual_parsed_hardware_events']==host['actual_cpl3_irqs']
    for result in host['results']:
        assert result['program']['initial_visible_fs_selector']==0x3b
        assert result['program']['initial_visible_gs_selector']==0x3b
        assert result['program']['initial_fs_base']==result['program']['initial_gs_base']==0
        observed=result['observations']
        assert observed['additional_idle_irqs']>=8 and observed['actual_nonzero_gs_workload_irqs']>=2
        assert observed['actual_syscall_returns']==21 and observed['actual_tls_invocations']==18
        assert observed['no_extra_return_credit_from_second_snapshot']
        assert observed['inherited_selector_values_before_source_boundary_qualified'] is False
        for snapshot in observed['snapshots']:
            assert snapshot['expected_per_call_owner_rows_are_not_direct_observations']
            assert snapshot['original_usercopy_import_counter_instrumented'] is False
            assert snapshot['old_APPLIED_record_used_as_standalone_authority'] is False
            assert snapshot['all15_idle_GPRs_compared'] and snapshot['whole_current_irq_frame160_compared']
            assert snapshot['whole_last_syscall_frame160_compared']
            assert snapshot['actual_user_tls_tuple'][1]!=0
            assert snapshot['inactive_kernel_gs_msr_independently_read_by_HMP'] is False
    for command in host['commands']:
        assert command['exit']==0
        for stream in ('stdout','stderr'):
            assert sha(Path(command[stream]).read_bytes())==command[stream+'_sha256']
    assert host['one_unchanged_kernel_image_for_all_cases']
    assert host['fresh_programs_after_native_freeze']
    assert host['observer_goal_not_read_by_kernel'] and not host['runtime_completion_protocol']
    assert host['external_readonly_qmp_observation'] and not host['live_guest_memory_or_register_writes']
    assert host['all_sources_tools_images_and_artifacts_reread']
    git=Path(shutil.which('git') or '').resolve();assert git.is_file()
    tools=dict(git=identity(git),python=identity(Path(sys.executable).resolve()))
    assert tools['python']==host['tools']['python']
    sources,source_receipt=bind_sources(output,git,host['source_inputs'])
    static=static_binding(static_path,host,sources)
    captured=emulator_binding(emulator_output)
    assert captured['binary']['sha256']==host['tools']['qemu_binary']['sha256']==emulator.QEMU_SHA256
    assert host['tools']['qemu']['sha256']==emulator.QEMU_SHA256
    inputs=complete_inventory(roots)
    inventory_path=output/'input-artifact-manifest.json';write_json(inventory_path,inputs)
    assert json.loads(inventory_path.read_bytes())==inputs==complete_inventory(roots)
    for relative,row in sources['inputs'].items():
        assert identity(ROOT/relative)==row['identity']
        assert (normal_path.parent/'inputs'/relative).read_bytes()==(ROOT/relative).read_bytes()
    assert normal_path.read_bytes()==original_normal and static_path.read_bytes()==original_static
    assert tools==dict(git=identity(git),python=identity(Path(sys.executable).resolve()))
    counts={key:host[key] for key in (
        'guest_boots','actual_cpl3_snapshots','actual_syscall_returns','actual_tls_invocations',
        'actual_set_requests','actual_get_requests','actual_legacy_getpid_requests',
        'actual_cpl3_irqs','actual_workload_irqs','actual_nonzero_gs_workload_irqs',
        'additional_idle_irqs','actual_parsed_hardware_events','normal_recorded_faults',
        'whole_data_bytes_compared','whole_stack_bytes_compared',
        'whole_copy_bytes_compared','whole_owner_bytes_compared','whole_kernel_readonly_bytes_compared')}
    result=dict(schema=SCHEMA,status='NORMAL_CPL3_SUBSET_PASS',
        source_commit=os.environ['GITHUB_SHA'],run_id=os.environ['GITHUB_RUN_ID'],
        run_attempt=os.environ['GITHUB_RUN_ATTEMPT'],job=os.environ['GITHUB_JOB'],
        normal_report=identity(normal_path),static=static,emulator=captured,
        normal_counts=counts,source_binding=source_receipt,source_inputs=len(sources['inputs']),
        input_artifact_manifest=identity(inventory_path),input_artifacts=len(inputs),
        observer_tools=tools,normal_cpl3_subset_qualified=True,
        nonzero_user_gs_timer_normal_subset_qualified=True,
        old_component_and_static_results_remain_separate=True,
        complete_source_and_artifact_sets_reread=True,
        normal_readback_additional_guest_boots=0,normal_readback_additional_subject_calls=0,
        immutable_original_HIA_objects_and_linked_text_preserved=True,
        per_call_owner_rows_are_expected_not_directly_observed=True,
        inactive_kernel_gs_authority_uses_bound_original_capture_and_versioned_timer=True,
        original_matrix_execution_credit=False,
        actual_general_task_identity_or_concurrency_qualified=False,
        **normal.scope())
    receipt_path=output/'report.json';write_json(receipt_path,result)
    assert json.loads(receipt_path.read_bytes())==result
    assert json.loads(inventory_path.read_bytes())==complete_inventory(roots)
    print('TLS_OWNER_RUNTIME_NORMAL_CI_RECEIPT_BEGIN')
    print(json.dumps(result,sort_keys=True))
    print('TLS_OWNER_RUNTIME_NORMAL_CI_RECEIPT_END')
    print('TLS_OWNER_RUNTIME_NORMAL_CI_SOURCE_BINDING_BEGIN')
    print(json.dumps(sources,sort_keys=True))
    print('TLS_OWNER_RUNTIME_NORMAL_CI_SOURCE_BINDING_END')


if __name__=='__main__':main()
