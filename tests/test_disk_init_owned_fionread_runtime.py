#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Qualify owned FIONREAD with ordinary disk programs and real syscall returns.

QMP only observes/stops. Full user pages, canonical state, original registers
and private scratch are compared with expectations from disk inputs and history.
"""
from __future__ import annotations
import argparse,json,secrets,sys,time
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit('FIONREAD qualification requires assertions')
import disk_init_runtime_support as support
import disk_init_owned_fionread_runtime_support as oracle
import test_disk_init_owned_stat_runtime as common
import test_disk_init_runtime as ordinary
import disk_init_pmm_observer as pmm_observer
import ext2_fixture_support as fixture_tools
from test_x86_virtio_blk_legacy import QEMU_SHA256,artifact_manifest,command,executable
ROOT,sha=support.ROOT,support.sha


def observe(output,built,fixture,machine,module):
    result=common.observe(output,built,fixture,machine,module,memory_oracle=oracle,qualify_metadata=False)
    _,get=common.memory_reader(machine,built['physical_binding']['symbols'])
    support.compare(get('system_context',122880)[81920:],bytes(40960),'complete unused vector and RWF scratch suffix')
    _,_,_,expected=common.predictions(machine,built['physical_binding']['symbols'],fixture,memory_oracle=oracle)
    rows=expected['rows'];io=[r for r in rows if r['fionread']]
    owned=[r for r in io if not support.COPY<=r['output_address']<support.COPY+4096]
    fault=[r for r in io if r['signed_result']==-14]
    unsupported=[r for r in io if r['owner_result']==-95]
    assert all(r['signed_result']==-25 and r['outer_owner_result']==-25 for r in unsupported)
    assert all(r['registers'][112:120]==support.words((-25)&oracle.MASK) and r['copied'] is None
        and r['segments']==[] and r['plan_after']==r['plan_before']
        and r['stage_after']==r['stage_before'] and r['state_after']==r['state_before'] for r in unsupported)
    summaries=[dict(index=r['index'],label=r['label'],number=r['number'],full_number=r['full_number'],result=r['signed_result'],
        fionread=r['fionread'],owner_result=r['owner_result'],outer_owner_result=r['outer_owner_result'],output_address=r['output_address'],
        remaining_hex=None if r['remaining'] is None else r['remaining'].hex(),permitted_prefix=r['permitted_prefix'],
        copied=r['copied'],segments=r['segments'],saved_hex=r['saved'].hex(),registers_hex=r['registers'].hex(),
        snapshot_hex=r['snapshot'].hex(),private_request_hex=r['private_request'].hex(),
        plan_before_hex=r['plan_before'].hex(),plan_after_hex=r['plan_after'].hex(),
        state_before_sha256=sha(r['state_before']),state_after_sha256=sha(r['state_after'])) for r in rows]
    support.write_json(Path(output)/'expected-fionread-calls.json',summaries)
    assert all(r['copied']==0 for r in fault)
    result.update(fionread_calls=len(io),owned_fionread_calls=len(owned),legacy_fionread_calls=len(io)-len(owned),
        successful_fionread_calls=sum(r['signed_result']==0 for r in io),fionread_faults=len(fault),
        complete_four_byte_outputs=sum(r['copied']==4 for r in io),
        faulting_partial_plans=sum(r['permitted_prefix'] in (1,2,3) for r in io),zero_prefix_plans=sum(r['permitted_prefix']==0 for r in io),
        actual_positive_transfers=sum(r['copied']==4 for r in owned),native_copied_bytes=sum(r['copied'] or 0 for r in owned),
        owner_refusals=sum(bool(r['owner_result']) for r in io),
        two_segment_transfers=sum(r['copied']==4 and len(r['segments'])==2 for r in owned),
        noncontiguous_two_segment_transfers=sum(r['copied']==4 and len(r['segments'])==2 and r['segments'][1][1]!=r['segments'][0][1]+4096 for r in owned),
        cursor_queries=sum(r['number']==8 and 'cursor' in r['label'] for r in rows),flag_queries=sum(r['number']==72 for r in rows),
        outer_context_bytes_observed=122880,additional_vector_scratch_bytes_compared=40960,
        incomplete_output_plans_write_no_user_bytes=True,canonical_state_cursor_and_flags_preserved=True,
        complete_original_registers_and_private_packet_preserved=True,retained_owner_object_unchanged=True,
        no_read_mode_or_pin_tail_preconditions_added=True,retained_owner_unsupported_errno=-95,unknown_command_profile_errno=-25,
        unsupported_owner_sentinels=len(unsupported),full_width_enotty_returns=len(unsupported),
        bounded_unknown_ioctl_enotty_qualified=True,
        linux_regular_unknown_command_errno=-25,legacy_owned_window_boundary_qualified=True,
        no_cross_class_four_byte_interval_exists=True,bounded_owned_fionread_qualified=True,
        path_input_owned_usercopy_qualified=False,general_usercopy_or_linux_compatibility_qualified=False)
    support.write_json(Path(output)/'observations.json',result);return result


def run_case(output,case,args,built,frozen):
    output.mkdir();report=dict(case=case,status='FAIL',runtime_image=built['executable']['image'])
    def save():support.write_json(output/'report.json',report)
    try:
        program=oracle.user_program(output/'program',frozen,case['variant'])
        fixture=support.make_disk(output/'disk',program,case['block_size'],frozen)
        before=Path(fixture['image']).read_bytes();module=None
        if case['module_bytes']:module=output/'module.bin';module.write_bytes(secrets.token_bytes(case['module_bytes']))
        assert program['created_monotonic_ns']>frozen
        report.update(program=program,fixture=fixture,module=support.identity(module) if module else None,
            disk_before_sha256=sha(before),program_created_after_runtime_and_observer_freeze=True);save()
        machine=support.run_machine(output,case['board'],case['ram_mib'],args.qemu,built,fixture,module=module,
            timeout=300,frame_dumper=common.frame_dumper(fixture,memory_oracle=oracle))
        report['machine']=machine;save();observations=observe(output,built,fixture,machine,module)
        after=Path(fixture['image']).read_bytes();assert after==before
        assert support.identity(program['path'])=={key:program[key] for key in ('path','bytes','sha256')}
        for name in ('source','object','linked','syscall_plan','pathname_inputs'):assert support.identity(program[name]['path'])==program[name]
        if module is not None:assert support.identity(module)==report['module']
        report.update(status='PASS',observations=observations,disk_unchanged=True,disk_after_sha256=sha(after),
            backing_disk_bytes_compared=len(before),external_qmp_quit=True,guest_memory_or_register_mutation=False)
    except BaseException as error:report.update(status='FAIL',bounded_owned_fionread_qualified=False,error=repr(error));raise
    finally:save()
    return report


def prepare(output):
    output=Path(output);output.mkdir(parents=True,exist_ok=False);frozen=time.monotonic_ns()
    initial=pmm_observer.reference.reference([(0,64*1024*1024,1,1)],[],kernel_start=0x100000,kernel_end=0x300000)
    claimed=pmm_observer.claim_reference.reference(initial);results=[]
    for variant in 'abcd':
        case=output/variant;case.mkdir();program=oracle.user_program(case/'program',frozen,variant);files={}
        for name,size,stride in (('alpha',2399,37),('beta',3073,43)):
            path=case/(name+'.bin');payload=bytes((i*stride+17)&255 for i in range(size));path.write_bytes(payload)
            files['/vfs/'+name+'.bin']=dict(payload_path=str(path),size=size,sha256=sha(payload))
        expected=oracle.expected(dict(program=program,files=files),initial,claimed);rows=expected['rows']
        result=dict(variant=variant,status='PASS',calls=len(rows),code_bytes=program['code_bytes'],
            fionread_calls=sum(r['fionread'] for r in rows),errno_returns=sum(r['signed_result']<0 for r in rows),
            unsupported_owner_sentinels=sum(r['owner_result']==-95 for r in rows),
            expected_full_width_enotty_returns=sum(r['signed_result']==-25 for r in rows),
            expected=[dict(label=r['label'],result=r['signed_result']) for r in rows])
        support.write_json(case/'report.json',result);results.append(result)
    report=dict(status='PASS',runtime_qualified=False,guest_executions=0,results=results,full_linux_acceptance='HOLD')
    support.write_json(output/'report.json',report);print(json.dumps(report))


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('runtime-report','qemu','qemu-binary'):parser.add_argument('--'+name,type=Path)
    parser.add_argument('--output',type=Path,required=True);parser.add_argument('--prepare-only',action='store_true')
    parser.add_argument('--smoke',action='store_true',help='Development-only PC first workload')
    args=parser.parse_args()
    for name,value in vars(args).items():
        if isinstance(value,Path):setattr(args,name,value.resolve())
    if args.prepare_only:
        if args.smoke or any(getattr(args,n) is not None for n in ('runtime_report','qemu','qemu_binary')):parser.error('--prepare-only takes only --output')
        prepare(args.output);return
    if any(getattr(args,n) is None for n in ('runtime_report','qemu','qemu_binary')):parser.error('runtime execution requires --runtime-report, --qemu and --qemu-binary')
    built=support.runtime.verify_runtime(args.runtime_report)
    assert built['status']=='BUILT' and built['runtime_qualified'] is False and built['native']['linked_object_count']==support.runtime.profile(built).NATIVE_OBJECT_COUNT
    assert built['owned_ioctl_syscalls']==[16] and built['owned_fionread_contract']['complete_admission_before_any_user_write'] is True
    assert built['owned_fionread_contract']['provider_unsupported_command_errno']==-95
    assert built['owned_fionread_contract']['unsupported_command_errno']==-25
    records=built['native']['usercopy_frame']['native']['contract']['records']
    imported=[r for r in records if r['kind']==1 and r['name']=='vfs_fionread_syscalls'];assert len(imported)==1
    assert (imported[0]['parameters'],imported[0]['result'],imported[0]['effects'])==([6,7,7],3,14)
    output=args.output;output.mkdir(parents=True,exist_ok=False)
    report=dict(schema='heptakernel.disk-init-owned-fionread-runtime-qualification.v1',status='FAIL',output=str(output),
        runtime_report=support.identity(args.runtime_report),runtime_image=built['executable']['image'],runtime_qualified=False,
        bounded_owned_fionread_qualified=False,bounded_unknown_ioctl_enotty_qualified=False,development_filtered=args.smoke,results=[],source_inputs={},tools={},
        one_runtime_image_for_all_cases=True,user_program_is_normal_disk_input=True,live_guest_memory_modified=False,
        external_readonly_qmp_observation=True,privileged_host_executions=0,runtime_test_oracle=False,runtime_syscall_quota=False,
        full_linux_acceptance='HOLD',general_usercopy_or_linux_compatibility_qualified=False,
        supervisor_fault_recovery_qualified=False,scheduler_or_smp_qualified=False,initial_six_frame_release_qualified=False)
    def save():support.write_json(output/'report.json',report)
    try:
        sources={str(p.relative_to(ROOT)):support.identity(p) for p in ordinary.source_paths()}
        for p in (Path(__file__).resolve(),Path(oracle.__file__).resolve()):assert str(p.relative_to(ROOT)) in sources
        for name,row in sources.items():
            target=output/'inputs'/name;target.parent.mkdir(parents=True,exist_ok=True);raw=(ROOT/name).read_bytes()
            assert sha(raw)==row['sha256'];target.write_bytes(raw)
        tools={n:support.identity(executable(n)) for n in ('as','ld','objdump')}
        tools.update(python=support.identity(Path(sys.executable).resolve()),qemu=support.identity(args.qemu),qemu_binary=support.identity(args.qemu_binary))
        for n in ('mke2fs','debugfs','e2fsck'):tools[n]=support.identity(fixture_tools.executable(n))
        assert tools['qemu_binary']['sha256']==QEMU_SHA256
        commands=[];version=command(output,'qemu-version',[args.qemu,'--version'],commands).decode();assert '10.0.13' in version
        frozen=time.monotonic_ns();assert frozen>built['image_frozen_monotonic_ns']
        report.update(source_inputs=sources,tools=tools,commands=commands,all_inputs_frozen_monotonic_ns=frozen,program_generation_after_input_freeze=True)
        support.write_json(output/'runtime-build-reference.json',dict(report=report['runtime_report'],image=report['runtime_image'],
            manifest=built['artifact_manifest'],external_native_artifacts_must_accompany_capsule=True));save()
        cases=[dict(name=board+'-'+v,board=board,variant=v,kind='positive',ram_mib=64 if v in 'ac' else 32,
            block_size=1024 if v in 'ac' else 4096,module_bytes=0 if v in 'ac' else 1024)
            for board in ('pc','q35') for v in 'abcd']
        if args.smoke:cases=cases[:1]
        for case in cases:report['results'].append(run_case(output/case['name'],case,args,built,frozen));save()
        ordinary.verify_inputs(report);observations=[r['observations'] for r in report['results']]
        totals={n:sum(r[n] for r in observations) for n in ('actual_syscalls','completed_returns','fionread_calls','owned_fionread_calls',
            'legacy_fionread_calls','successful_fionread_calls','fionread_faults','complete_four_byte_outputs','faulting_partial_plans',
            'zero_prefix_plans','actual_positive_transfers','native_copied_bytes','owner_refusals','unsupported_owner_sentinels','full_width_enotty_returns','two_segment_transfers',
            'noncontiguous_two_segment_transfers','cursor_queries','flag_queries','errno_returns','complete_return_register_bytes_compared',
            'exact_intermediate_snapshot_bytes','complete_initial_user_frame_bytes_compared','complete_anonymous_physical_bytes_compared',
            'complete_vfs_context_bytes_compared','whole_vm_publication_bytes_compared','outer_context_bytes_observed','additional_vector_scratch_bytes_compared')}
        if not args.smoke:
            assert len(observations)==8 and totals['actual_syscalls']==totals['completed_returns']==2*sum(len(oracle.plan(v)) for v in 'abcd')
            assert all(totals[n]>0 for n in ('legacy_fionread_calls','successful_fionread_calls','fionread_faults','faulting_partial_plans',
                'zero_prefix_plans','owner_refusals','noncontiguous_two_segment_transfers','cursor_queries','flag_queries'))
            assert totals['full_width_enotty_returns']==totals['unsupported_owner_sentinels']==52
        report.update(status='PASS',runtime_qualified=not args.smoke,bounded_owned_fionread_qualified=not args.smoke,
            bounded_unknown_ioctl_enotty_qualified=not args.smoke,
            boots=len(observations),**totals,all_anonymous_pages_released=True,initial_six_frames_retained=True,
            all_transferred_physical_pages_observed_in_full=True,all_sources_tools_runtime_and_disk_inputs_reread=True,
            artifact_manifest=artifact_manifest(output));ordinary.verify_inputs(report)
    except BaseException as error:report.update(status='FAIL',runtime_qualified=False,bounded_owned_fionread_qualified=False,error=repr(error));raise
    finally:save()
    print(json.dumps({k:report.get(k) for k in ('status','boots','actual_syscalls','fionread_calls','fionread_faults','native_copied_bytes','bounded_owned_fionread_qualified')}))

if __name__=='__main__':main()

