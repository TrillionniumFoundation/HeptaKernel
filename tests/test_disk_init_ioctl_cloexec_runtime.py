#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Observe descriptor ioctls through ordinary disk programs on PC and Q35."""
from __future__ import annotations
import argparse,gc,json,secrets,struct,sys,time
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('Descriptor ioctl qualification requires assertions')
import disk_init_runtime_support as support
import disk_init_ioctl_cloexec_runtime_support as oracle
import linux_owned_cloexec_reference as linux_reference
import test_disk_init_owned_stat_runtime as common
import test_disk_init_runtime as ordinary
import disk_init_pmm_observer as pmm_observer
import ext2_fixture_support as fixture_tools
from test_x86_virtio_blk_legacy import QEMU_SHA256,artifact_manifest,command,executable
ROOT,sha=support.ROOT,support.sha


def reference_projection(rows,data,reference):
    """Compare actual ioctl/F_GETFD return records with observed Linux effects.

    This projection rebases descriptor slots and excludes argument addresses,
    OFD status flags and allocation policy. Complete HIA memory remains subject
    to the separate per-program oracle; this is not a full ABI equivalence claim.
    """
    by_label={row['label']:row for row in rows}
    def returned(label):
        row=by_label[label];at=support.RESULT_OFFSET+160*row['index']+112
        value=struct.unpack_from('<Q',data,at)[0]
        return support.host.signed(value)
    groups=[
        ('sequence-first-independent-high-fd','initial-target-flags','initial-alias-flags','first-target-flags','first-alias-flags'),
        ('sequence-repeat-independent-high-command','first-target-flags','first-alias-flags','repeat-target-flags','repeat-alias-flags'),
        ('sequence-final-independent-high-number','repeat-target-flags','repeat-alias-flags','final-target-flags','final-alias-flags'),
        ('legacy-argument-guard','final-target-flags','final-alias-flags','legacy-target-flags','legacy-alias-flags'),
        ('change-only-alias','legacy-alias-flags','legacy-target-flags','alias-after-own-change','target-after-alias-change'),
        ('set-reopened-generation','reopened-flags-start-clear','surviving-alias-flags','reopened-target-flags','alias-after-reopen')]
    matches=[]
    for call,target_before,alias_before,target_after,alias_after in groups:
        observation=dict(result=returned(call),target_before=returned(target_before),target_after=returned(target_after),
            alias_before=returned(alias_before),alias_after=returned(alias_after))
        command_value=by_label[call]['command'];observed=[]
        for board in ('host','pc','q35'):
            matching=[row for row in reference['campaigns'][board]['rows']
                if row['command']&0xffffffff==command_value and row['observed']==observation]
            assert matching,(call,board,observation)
            observed.append(dict(board=board,fixture=matching[0]['index'],step=matching[0]['step'],
                source_record_offset=matching[0]['record_offset']))
        matches.append(dict(call_index=by_label[call]['index'],label=call,actual_observation=observation,
            actual_query_indices=[by_label[label]['index'] for label in (target_before,alias_before,target_after,alias_after)],
            linux_observations=observed))
    return matches


def observe(output,built,fixture,machine,module,reference):
    result=common.observe(output,built,fixture,machine,module,memory_oracle=oracle,qualify_metadata=False)
    _,get=common.memory_reader(machine,built['physical_binding']['symbols'])
    support.compare(get('system_context',122880)[81920:],bytes(40960),'unused vector and RWF scratch')
    _,_,_,expected=common.predictions(machine,built['physical_binding']['symbols'],fixture,memory_oracle=oracle)
    rows=expected['rows'];io=[row for row in rows if row['ioctl']];clo=[row for row in io if row['cloexec']]
    data=b''.join(Path(machine['dumps']['allocated-user-data'+str(index)]['file']['path']).read_bytes() for index in range(4))
    matches=reference_projection(rows,data,reference)
    summaries=[]
    for row in rows:
        at=support.RESULT_OFFSET+160*row['index'];actual=data[at:at+160]
        assert actual==row['registers']
        summaries.append(dict(index=row['index'],label=row['label'],number=row['number'],full_number=row['full_number'],
            result=row['signed_result'],actual_registers_hex=actual.hex(),ioctl=row['ioctl'],cloexec=row['cloexec'],
            command=row['command'],owner_result=row['owner_result'],
            expected_descriptor_flags_before=row['descriptor_flags_before'],expected_descriptor_flags_after=row['descriptor_flags_after'],
            snapshot_hex=row['snapshot'].hex(),snapshot_slot=row['snapshot_slot'],snapshot_address=row['snapshot_address'],
            saved_hex=row['saved'].hex(),private_request_hex=row['private_request'].hex(),
            state_before_sha256=sha(row['state_before']),state_after_sha256=sha(row['state_after']),
            stage_before_sha256=sha(row['stage_before']),stage_after_sha256=sha(row['stage_after'])))
    support.write_json(Path(output)/'cloexec-calls.json',summaries)
    support.write_json(Path(output)/'linux-effect-comparisons.json',matches)
    assert all(row['copied'] is None and row['segments']==[] and row['plan_after']==row['plan_before'] for row in io)
    assert len(io)==12 and len(clo)==8 and len(matches)==6
    result.update(ioctl_calls=len(io),cloexec_calls=len(clo),successful_cloexec_calls=sum(row['signed_result']==0 for row in clo),
        ebadf_returns=sum(row['signed_result']==-9 for row in io),enotty_returns=sum(row['signed_result']==-25 for row in io),
        flag_queries=sum(row['number']==72 and row['command']==1 for row in rows),
        independent_reference_effect_matches=len(matches),reference_observation_comparisons=3*len(matches),
        exact_register_return_bytes=160*len(rows),outer_context_bytes_observed=122880,
        additional_vector_scratch_bytes_compared=40960,no_ioctl_planner_publication=True,
        argument_buffers_unchanged_by_cloexec=True,selected_descriptor_flag_only_changes=True,
        repeated_commands_idempotent=True,close_and_reopen_generation_qualified=True,
        no_read_mode_precondition_added=True,original_provider_body_unchanged=True,
        complete_original_registers_and_private_packet_preserved=True,
        actual_descriptor_flags_observed_via_fcntl_returns=True,complete_per_call_kernel_state_observed=False,
        reference_match_fields=['low32 command','result','target flags before/after','alias flags before/after'],
        reference_argument_addresses_and_ofd_flags_not_projected=True,
        bounded_ioctl_cloexec_qualified=True,general_ioctl_or_execve_qualified=False)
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
        report['machine']=machine;save();observations=observe(output,built,fixture,machine,module,args.reference)
        after=Path(fixture['image']).read_bytes();assert after==before
        assert support.identity(program['path'])=={key:program[key] for key in ('path','bytes','sha256')}
        for name in ('source','object','linked','syscall_plan','pathname_inputs'):assert support.identity(program[name]['path'])==program[name]
        if module is not None:assert support.identity(module)==report['module']
        report.update(status='PASS',observations=observations,disk_unchanged=True,disk_after_sha256=sha(after),
            backing_disk_bytes_compared=len(before),external_qmp_quit=True,guest_memory_or_register_mutation=False)
    except BaseException as error:report.update(status='FAIL',bounded_ioctl_cloexec_qualified=False,error=repr(error));raise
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
        result=dict(variant=variant,status='PASS',planned_calls=len(rows),code_bytes=program['code_bytes'],
            planned_ioctl_calls=sum(row['ioctl'] for row in rows),
            planned_cloexec_calls=sum(row['cloexec'] for row in rows),
            planned_ebadf_returns=sum(row['signed_result']==-9 for row in rows),
            planned_enotty_returns=sum(row['signed_result']==-25 for row in rows),
            expected=[dict(label=row['label'],result=row['signed_result']) for row in rows])
        support.write_json(case/'report.json',result);results.append(result)
    report=dict(status='PASS',runtime_qualified=False,guest_executions=0,results=results,full_linux_acceptance='HOLD')
    support.write_json(output/'report.json',report)
    print(json.dumps({key:report[key] for key in ('status','guest_executions','runtime_qualified','results')}))


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('runtime-report','linux-reference-report','qemu','qemu-binary'):
        parser.add_argument('--'+name,type=Path)
    parser.add_argument('--output',type=Path,required=True)
    parser.add_argument('--prepare-only',action='store_true')
    parser.add_argument('--smoke',action='store_true',help='Development-only PC first workload')
    args=parser.parse_args()
    for name,value in vars(args).items():
        if isinstance(value,Path):setattr(args,name,value.resolve())
    required=('runtime_report','linux_reference_report','qemu','qemu_binary')
    if args.prepare_only:
        if args.smoke or any(getattr(args,name) is not None for name in required):parser.error('--prepare-only takes only --output')
        prepare(args.output);return
    if any(getattr(args,name) is None for name in required):
        parser.error('runtime qualification requires runtime/reference reports and pinned QEMU paths')
    args.reference=json.loads(args.linux_reference_report.read_bytes())
    assert args.reference['schema']=='heptakernel.linux-owned-cloexec-reference.v1' and args.reference['status']=='PASS'
    reference_receipt=linux_reference.verify_saved(args.reference)
    built=support.runtime.verify_runtime(args.runtime_report)
    assert built['status']=='BUILT' and built['runtime_qualified'] is False
    assert built['native']['linked_object_count']==support.runtime.profile(built).NATIVE_OBJECT_COUNT
    native_object_count=built['native']['linked_object_count']
    contract=built['native']['usercopy_frame']['binding']['contract']
    assert contract['owned_ioctl_commands']==[0x541b,0x5450,0x5451]
    assert contract['descriptor_cloexec']['provider']=='vfs_dupfd_syscalls'
    assert contract['descriptor_cloexec']['argument_pointer_ignored'] is True
    records=built['native']['usercopy_frame']['native']['contract']['records']
    imported=[row for row in records if row['kind']==1 and row['name']=='vfs_dupfd_syscalls']
    assert len(imported)==1 and (imported[0]['parameters'],imported[0]['result'],imported[0]['effects'])==([6,7,7],3,14)
    # Native objects and ABI were fully verified above. Guest observers need
    # only these immutable bindings; both final full verifiers remain intact.
    built=dict(executable={'image':built['executable']['image']},
        physical_binding=built['physical_binding'],
        image_frozen_monotonic_ns=built['image_frozen_monotonic_ns'],
        artifact_manifest=built['artifact_manifest'])
    del contract,records,imported
    gc.collect()
    output=args.output;output.mkdir(parents=True,exist_ok=False)
    report=dict(schema='heptakernel.disk-init-ioctl-cloexec-runtime-qualification.v1',status='FAIL',output=str(output),
        runtime_report=support.identity(args.runtime_report),runtime_image=built['executable']['image'],runtime_qualified=False,
        linux_reference_report=support.identity(args.linux_reference_report),linux_reference_readback=reference_receipt,
        bounded_ioctl_cloexec_qualified=False,development_filtered=args.smoke,results=[],source_inputs={},tools={},
        one_runtime_image_for_all_cases=True,user_program_is_normal_disk_input=True,live_guest_memory_modified=False,
        external_readonly_qmp_observation=True,privileged_host_executions=0,runtime_test_oracle=False,runtime_syscall_quota=False,
        general_ioctl_or_execve_qualified=False,full_linux_acceptance='HOLD')
    def save():support.write_json(output/'report.json',report)
    try:
        sources={str(path.relative_to(ROOT)):support.identity(path) for path in ordinary.source_paths()}
        for path in (Path(__file__).resolve(),Path(oracle.__file__).resolve(),Path(linux_reference.__file__).resolve()):
            assert str(path.relative_to(ROOT)) in sources
        sources[str(linux_reference.SOURCE.relative_to(ROOT))]=support.identity(linux_reference.SOURCE)
        for name,row in sources.items():
            target=output/'inputs'/name;target.parent.mkdir(parents=True,exist_ok=True);raw=(ROOT/name).read_bytes()
            assert sha(raw)==row['sha256'];target.write_bytes(raw)
        tools={name:support.identity(executable(name)) for name in ('as','ld','objdump')}
        tools.update(python=support.identity(Path(sys.executable).resolve()),qemu=support.identity(args.qemu),qemu_binary=support.identity(args.qemu_binary))
        for name in ('mke2fs','debugfs','e2fsck'):tools[name]=support.identity(fixture_tools.executable(name))
        assert tools['qemu_binary']['sha256']==QEMU_SHA256
        commands=[];version=command(output,'qemu-version',[args.qemu,'--version'],commands).decode();assert '10.0.13' in version
        frozen=time.monotonic_ns();assert frozen>built['image_frozen_monotonic_ns']
        report.update(source_inputs=sources,tools=tools,commands=commands,all_inputs_frozen_monotonic_ns=frozen,
            program_generation_after_input_freeze=True,native_object_count=native_object_count)
        support.write_json(output/'runtime-build-reference.json',dict(report=report['runtime_report'],image=report['runtime_image'],
            manifest=built['artifact_manifest'],external_native_artifacts_must_accompany_capsule=True,
            linux_reference_report=report['linux_reference_report'],external_linux_reference_artifacts_must_accompany_capsule=True));save()
        cases=[dict(name=board+'-'+variant,board=board,variant=variant,kind='positive',
            ram_mib=64 if variant in 'ac' else 32,block_size=1024 if variant in 'ac' else 4096,
            module_bytes=0 if variant in 'ac' else 1024) for board in ('pc','q35') for variant in 'abcd']
        if args.smoke:cases=cases[:1]
        for case in cases:
            report['results'].append(run_case(output/case['name'],case,args,built,frozen));save()
        ordinary.verify_inputs(report)
        assert support.identity(args.linux_reference_report)==report['linux_reference_report']
        assert linux_reference.verify_saved(args.reference)==reference_receipt
        observations=[row['observations'] for row in report['results']]
        totals={name:sum(row[name] for row in observations) for name in (
            'actual_syscalls','completed_returns','ioctl_calls','cloexec_calls','successful_cloexec_calls',
            'ebadf_returns','enotty_returns','flag_queries','independent_reference_effect_matches','reference_observation_comparisons',
            'exact_register_return_bytes','outer_context_bytes_observed','additional_vector_scratch_bytes_compared',
            'complete_return_register_bytes_compared','exact_intermediate_snapshot_bytes','complete_initial_user_frame_bytes_compared',
            'complete_anonymous_physical_bytes_compared','complete_vfs_context_bytes_compared','whole_vm_publication_bytes_compared')}
        if not args.smoke:
            assert len(observations)==8 and totals['actual_syscalls']==totals['completed_returns']==2*sum(len(oracle.plan(v)) for v in 'abcd')
            assert (totals['ioctl_calls'],totals['cloexec_calls'],totals['successful_cloexec_calls'])==(96,64,48)
            assert totals['ebadf_returns']==totals['enotty_returns']==24
            assert totals['independent_reference_effect_matches']==48 and totals['reference_observation_comparisons']==144
        report.update(status='PASS',runtime_qualified=not args.smoke,bounded_ioctl_cloexec_qualified=not args.smoke,
            boots=len(observations),**totals,all_anonymous_pages_released=True,initial_six_frames_retained=True,
            all_sources_tools_runtime_reference_and_disk_inputs_reread=True,artifact_manifest=artifact_manifest(output))
        ordinary.verify_inputs(report)
    except BaseException as error:
        report.update(status='FAIL',runtime_qualified=False,bounded_ioctl_cloexec_qualified=False,error=repr(error));raise
    finally:save()
    print(json.dumps({key:report.get(key) for key in ('status','boots','actual_syscalls','ioctl_calls','cloexec_calls',
        'successful_cloexec_calls','ebadf_returns','enotty_returns','bounded_ioctl_cloexec_qualified')}))


if __name__=='__main__':main()


