#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Qualify the explicit normalized-open runtime with real PC and Q35 returns.

One frozen image runs all workloads. External QMP only observes and stops it;
complete user pages, owned physical pages, allocator, VFS graph and register
records are compared with Python models built from ordinary disk inputs.
"""
from __future__ import annotations
import argparse,json,secrets,sys,time
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit('Normalized-open runtime qualification requires assertions')
import disk_init_runtime_support as support
import disk_init_open_normalized_runtime_support as oracle
import disk_init_open_normalized_runtime_selection as selection
import build_disk_init_open_normalized_runtime as candidate_builder
import test_disk_init_owned_stat_runtime as common
import test_disk_init_runtime as ordinary
import disk_init_pmm_observer as pmm_observer
import ext2_fixture_support as fixture_tools
from test_x86_virtio_blk_legacy import QEMU_SHA256,artifact_manifest,command,executable
ROOT,sha=support.ROOT,support.sha


def observe(output,built,fixture,machine,module):
    result=common.observe(output,built,fixture,machine,module,memory_oracle=oracle,qualify_metadata=False)
    _,_,_,expected=common.predictions(machine,built['physical_binding']['symbols'],fixture,memory_oracle=oracle)
    rows=expected['rows'];opening=[r for r in rows if r['opening']];owned=[r for r in opening if r['path_owned']]
    io=[r for r in rows if r['owned_io']]
    summaries=[dict(index=r['index'],label=r['label'],number=r['number'],result=r['signed_result'],
        owned_path=r['path_owned'],path_address=r['path_address'],path_copied=r['path_copied'],path_segments=r['path_segments'],
        owned_io=r['owned_io'],admitted=r['admitted'],copied=r['copied'],segments=r['segments'],
        saved_hex=r['saved'].hex(),registers_hex=r['registers'].hex(),snapshot_hex=r['snapshot'].hex(),
        packet_after_hex=r['packet_after'].hex(),private_request_hex=r['private_request'].hex(),
        state_before_sha256=sha(r['state_before']),state_after_sha256=sha(r['state_after'])) for r in rows]
    support.write_json(Path(output)/'expected-open-calls.json',summaries)
    result.update(open_calls=len(opening),owned_open_calls=len(owned),legacy_open_calls=len(opening)-len(owned),
        open_syscall_calls=sum(r['number']==2 for r in opening),openat_syscall_calls=sum(r['number']==257 for r in opening),
        successful_owned_opens=sum(r['signed_result']>=0 for r in owned),owned_open_refusals=sum(r['signed_result']<0 for r in owned),
        owned_pathname_calls=len(owned),pathname_copied_bytes=sum(r['path_copied'] or 0 for r in owned),
        pathname_two_segment_transfers=sum(len(r['path_segments'])==2 for r in owned),
        pathname_noncontiguous_transfers=sum(len(r['path_segments'])==2 and r['path_segments'][1][1]!=r['path_segments'][0][1]+4096 for r in owned),
        pathname_short_captures=sum(r['path_copied'] is not None and r['path_copied']<64 for r in owned),
        owned_read_calls=sum(r['number']==0 for r in io),owned_write_calls=sum(r['number']==1 for r in io),
        native_copied_bytes=sum(r['copied'] or 0 for r in io),
        actual_positive_transfers=sum(bool(r['copied'] and r['copied']>0) for r in io),
        owned_pathname_successes=sum(r['signed_result']>=0 for r in owned),
        open_failures_preserve_canonical_state=True,open_packet_and_original_register_snapshot_restored=True,
        original_native_open_owner_objects_reused=False,normalized_native_open_owner_selected=True,full_width_errno_returns_checked=True,
        final_all_descriptors_closed=True,bounded_owned_open_qualified=True,
        path_input_owned_usercopy_qualified=True,general_usercopy_or_linux_compatibility_qualified=False)
    support.write_json(Path(output)/'observations.json',result);return result


def run_case(output,case,args,built,frozen):
    output.mkdir();report=dict(case=case,status='FAIL',runtime_image=built['executable']['image'])
    def save():support.write_json(output/'report.json',report)
    try:
        program=oracle.user_program(output/'program',frozen,case['variant'])
        fixture=support.make_disk(output/'disk',program,case['block_size'],frozen)
        before=Path(fixture['image']).read_bytes();module=None
        if case['module_bytes']:
            module=output/'module.bin';module.write_bytes(secrets.token_bytes(case['module_bytes']))
        assert program['created_monotonic_ns']>frozen
        report.update(program=program,fixture=fixture,module=support.identity(module) if module else None,
            disk_before_sha256=sha(before),program_created_after_runtime_and_observer_freeze=True);save()
        machine=support.run_machine(output,case['board'],case['ram_mib'],args.qemu,built,fixture,module=module,
            timeout=300,frame_dumper=common.frame_dumper(fixture,memory_oracle=oracle))
        report['machine']=machine;save()
        observations=observe(output,built,fixture,machine,module)
        after=Path(fixture['image']).read_bytes();assert after==before
        assert support.identity(program['path'])=={key:program[key] for key in ('path','bytes','sha256')}
        for name in ('source','object','linked','syscall_plan','pathname_inputs'):
            assert support.identity(program[name]['path'])==program[name]
        if module is not None:assert support.identity(module)==report['module']
        report.update(status='PASS',observations=observations,disk_unchanged=True,disk_after_sha256=sha(after),
            backing_disk_bytes_compared=len(before),external_qmp_quit=True,guest_memory_or_register_mutation=False)
    except BaseException as error:
        report.update(status='FAIL',runtime_qualified=False,bounded_owned_open_qualified=False,
            path_input_owned_usercopy_qualified=False,error=repr(error));raise
    finally:save()
    return report


def prepare(output):
    output=Path(output);output.mkdir(parents=True,exist_ok=False)
    frozen=time.monotonic_ns()
    initial=pmm_observer.reference.reference([(0,64*1024*1024,1,1)],[],kernel_start=0x100000,kernel_end=0x300000)
    claimed=pmm_observer.claim_reference.reference(initial);results=[]
    for variant in ('a','b'):
        case=output/variant;case.mkdir();program=oracle.user_program(case/'program',frozen,variant);files={}
        for name,size,stride in (('alpha',2399,37),('beta',3073,43)):
            path=case/(name+'.bin');payload=bytes((i*stride+17)&255 for i in range(size));path.write_bytes(payload)
            files['/vfs/'+name+'.bin']=dict(payload_path=str(path),size=size,sha256=sha(payload))
        expected=oracle.expected(dict(program=program,files=files),initial,claimed)
        rows=expected['rows'];result=dict(variant=variant,status='PASS',calls=len(rows),code_bytes=program['code_bytes'],
            owned_open_calls=sum(r['path_owned'] for r in rows),owned_io_calls=sum(r['owned_io'] for r in rows),
            errno_returns=sum(r['signed_result']<0 for r in rows),
            expected=[dict(label=r['label'],result=r['signed_result']) for r in rows])
        support.write_json(case/'report.json',result);results.append(result)
    report=dict(status='PASS',runtime_qualified=False,guest_executions=0,results=results,full_linux_acceptance='HOLD')
    support.write_json(output/'report.json',report);print(json.dumps(report))


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('runtime-report','qemu','qemu-binary'):parser.add_argument('--'+name,type=Path)
    parser.add_argument('--output',type=Path,required=True)
    parser.add_argument('--prepare-only',action='store_true')
    parser.add_argument('--smoke',action='store_true',help='Development-only PC first workload')
    args=parser.parse_args()
    for name,value in vars(args).items():
        if isinstance(value,Path):setattr(args,name,value.resolve())
    if args.prepare_only:
        if args.smoke or any(getattr(args,name) is not None for name in ('runtime_report','qemu','qemu_binary')):
            parser.error('--prepare-only takes only --output')
        prepare(args.output);return
    if any(getattr(args,name) is None for name in ('runtime_report','qemu','qemu_binary')):
        parser.error('runtime execution requires --runtime-report, --qemu and --qemu-binary')
    original_report=args.runtime_report
    candidate,built=candidate_builder.verify(original_report)
    candidate_identity=support.identity(original_report)
    args.runtime_report=Path(candidate['runtime_report']['path'])
    with selection.selected():
        qualify(args,built,candidate,candidate_identity)
    assert not selection.ACTIVE
    assert support.identity(original_report)==candidate_identity
    assert selection.binding()==candidate['selection']


def compare_retained_objects(candidate,built):
    baseline=json.loads(Path(candidate['baseline_report']['path']).read_bytes())
    assert support.identity(candidate['baseline_report']['path'])==candidate['baseline_report']
    before,after=baseline['native'],built['native']
    assert before['linked_object_count']==after['linked_object_count']==101
    changed=[]
    for index,(old_path,old_sha,new_path,new_sha) in enumerate(zip(
            before['object_paths'],before['object_sha256'],after['object_paths'],after['object_sha256'],strict=True)):
        old,new=Path(old_path).read_bytes(),Path(new_path).read_bytes()
        assert sha(old)==old_sha and sha(new)==new_sha
        if old!=new:changed.append(index)
    assert changed==[candidate['selected_open']['index']]
    assert before['usercopy_frame']['native']['object_sha256']==after['usercopy_frame']['native']['object_sha256']
    return dict(changed_object_indices=changed,changed_objects=1,unchanged_complete_objects=100,
        caller_object_sha256=after['usercopy_frame']['native']['object_sha256'],
        unchanged_caller_machine_code=True,selected_source=selection.normalized.identity(selection.author.SOURCE),
        baseline_report=candidate['baseline_report'],historical_receipts_rewritten=False)


def qualify(args,built,candidate,candidate_identity):
    assert built['status']=='BUILT' and built['runtime_qualified'] is False
    assert built['native']['linked_object_count']==101 and built['owned_usercopy_open_syscalls']==[2,257]
    records=built['native']['usercopy_frame']['native']['contract']['records']
    for name,parameters in (('vfs_open_syscalls',[6,7,7]),('native_vfs_legacy_open',[7,7,7])):
        imported=[r for r in records if r['kind']==1 and r['name']==name];assert len(imported)==1
        assert (imported[0]['parameters'],imported[0]['result'],imported[0]['effects'])==(parameters,3,14)
    output=args.output;output.mkdir(parents=True,exist_ok=False)
    report=dict(schema='heptakernel.disk-init-normalized-open-runtime-qualification.v1',status='FAIL',output=str(output),
        runtime_report=support.identity(args.runtime_report),runtime_image=built['executable']['image'],runtime_qualified=False,
        normalized_candidate_report=candidate_identity,normalized_selection=selection.binding(),
        baseline_object_comparison=compare_retained_objects(candidate,built),
        memory_oracle=oracle.memory_oracle_binding(),normalized_flag_profile=dict(oracle.FLAG_PROFILE),
        default_runtime_selected=False,
        prior_guest_credit_transferred=False,normalized_open_runtime_qualified=False,
        bounded_owned_open_qualified=False,development_filtered=args.smoke,results=[],source_inputs={},tools={},
        one_runtime_image_for_all_cases=True,user_program_is_normal_disk_input=True,live_guest_memory_modified=False,
        external_readonly_qmp_observation=True,privileged_host_executions=0,runtime_test_oracle=False,runtime_syscall_quota=False,
        full_linux_acceptance='HOLD',general_usercopy_or_linux_compatibility_qualified=False,
        supervisor_fault_recovery_qualified=False,scheduler_or_smp_qualified=False,initial_six_frame_release_qualified=False)
    def save():support.write_json(output/'report.json',report)
    try:
        sources={str(path.relative_to(ROOT)):support.identity(path) for path in ordinary.source_paths()}
        for path in (Path(__file__).resolve(),Path(oracle.__file__).resolve()):assert str(path.relative_to(ROOT)) in sources
        for name,row in sources.items():
            target=output/'inputs'/name;target.parent.mkdir(parents=True,exist_ok=True)
            raw=(ROOT/name).read_bytes();assert sha(raw)==row['sha256'];target.write_bytes(raw)
        tools={name:support.identity(executable(name)) for name in ('as','ld','objdump')}
        tools.update(python=support.identity(Path(sys.executable).resolve()),qemu=support.identity(args.qemu),qemu_binary=support.identity(args.qemu_binary))
        for name in ('mke2fs','debugfs','e2fsck'):tools[name]=support.identity(fixture_tools.executable(name))
        assert tools['qemu_binary']['sha256']==QEMU_SHA256
        commands=[];version=command(output,'qemu-version',[args.qemu,'--version'],commands).decode();assert '10.0.13' in version
        frozen=time.monotonic_ns();assert frozen>built['image_frozen_monotonic_ns']
        report.update(source_inputs=sources,tools=tools,commands=commands,all_inputs_frozen_monotonic_ns=frozen,
            program_generation_after_input_freeze=True)
        support.write_json(output/'runtime-build-reference.json',dict(report=report['runtime_report'],image=report['runtime_image'],
            manifest=built['artifact_manifest'],external_native_artifacts_must_accompany_capsule=True));save()
        cases=[dict(name=board+'-'+variant,board=board,variant=variant,kind='positive',ram_mib=64 if variant=='a' else 32,
            block_size=1024 if variant=='a' else 4096,module_bytes=0 if variant=='a' else 1024)
            for board in ('pc','q35') for variant in ('a','b')]
        if args.smoke:cases=cases[:1]
        for case in cases:report['results'].append(run_case(output/case['name'],case,args,built,frozen));save()
        ordinary.verify_inputs(report);observations=[r['observations'] for r in report['results']]
        totals={name:sum(r[name] for r in observations) for name in ('actual_syscalls','completed_returns',
            'open_calls','owned_open_calls','legacy_open_calls','open_syscall_calls','openat_syscall_calls',
            'successful_owned_opens','owned_open_refusals','owned_pathname_calls','pathname_copied_bytes',
            'pathname_two_segment_transfers','pathname_noncontiguous_transfers','pathname_short_captures',
            'owned_read_calls','owned_write_calls','native_copied_bytes','errno_returns',
            'complete_return_register_bytes_compared','exact_intermediate_snapshot_bytes','complete_initial_user_frame_bytes_compared',
            'complete_anonymous_physical_bytes_compared','complete_vfs_context_bytes_compared','whole_vm_publication_bytes_compared')}
        if not args.smoke:
            assert len(observations)==4 and totals['actual_syscalls']==totals['completed_returns']==2*sum(len(oracle.plan(v)) for v in ('a','b'))
            assert all(totals[name]>0 for name in ('open_syscall_calls','openat_syscall_calls','owned_read_calls','owned_write_calls',
                'successful_owned_opens','owned_open_refusals','pathname_noncontiguous_transfers','pathname_short_captures'))
        report.update(status='PASS',runtime_qualified=not args.smoke,normalized_open_runtime_qualified=not args.smoke,
            guest_executions=len(observations),bounded_owned_open_qualified=not args.smoke,
            path_input_owned_usercopy_qualified=not args.smoke,boots=len(observations),**totals,
            all_anonymous_pages_released=True,initial_six_frames_retained=True,all_transferred_physical_pages_observed_in_full=True,
            all_sources_tools_runtime_and_disk_inputs_reread=True,artifact_manifest=artifact_manifest(output))
        ordinary.verify_inputs(report)
    except BaseException as error:
        report.update(status='FAIL',runtime_qualified=False,normalized_open_runtime_qualified=False,bounded_owned_open_qualified=False,
            path_input_owned_usercopy_qualified=False,error=repr(error));raise
    finally:save()
    print(json.dumps({key:report.get(key) for key in ('status','boots','actual_syscalls','owned_open_calls','pathname_copied_bytes','native_copied_bytes','bounded_owned_open_qualified')}))


if __name__=='__main__':main()
