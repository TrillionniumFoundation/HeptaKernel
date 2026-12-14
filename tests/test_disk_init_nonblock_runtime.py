#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Qualify regular-file NONBLOCK sharing with normal disk programs and real returns.

One frozen runtime image runs both workloads on PC and Q35. Read-only QMP
observes complete memory after the user program reaches its own pause loop.
No guest memory/register patch, invalid user pointer, or deliberate fault is used.
"""
from __future__ import annotations
import argparse,json,secrets,sys,time
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('NONBLOCK runtime qualification requires assertions')
import disk_init_runtime_support as support
import disk_init_nonblock_runtime_support as oracle
import test_disk_init_owned_stat_runtime as common
import test_disk_init_runtime as ordinary
import disk_init_pmm_observer as pmm_observer
import ext2_fixture_support as fixture_tools
from test_x86_virtio_blk_legacy import QEMU_SHA256,artifact_manifest,command,executable
ROOT,sha=support.ROOT,support.sha


def require_runtime(built):
    assert built['status']=='BUILT' and built['runtime_qualified'] is False
    assert built['native_linked_object_count']==built['native']['linked_object_count']==97
    assert len(built['native_call_binding'])==26
    native=built['native']
    assert native['nonblock_existing_objects_unchanged']==95
    assert native['nonblock_added_object_count']==1 and native['nonblock_old_provider_objects_changed']==0
    assert native['nonblock_two_entries_same_object'] and native['nonblock_owned_by_hia']
    component=native['nonblock']
    assert component['schema']=='heptakernel.disk-init-nonblock-native.v1' and component['status']=='COMPILED'
    assert json.loads(Path(native['nonblock_report']['path']).read_bytes())==component
    assert support.identity(native['nonblock_report']['path'])==native['nonblock_report']
    gate=component['graph']['prelink']
    assert (gate['objects'],gate['records'],gate['relocations'],gate['object_capacity'])==(1,2,0,24)
    binding=built['native_nonblock_binding'];physical=built['physical_binding']
    symbols=physical['symbols'];roots=physical['native_nonblock_containment']
    assert symbols['system_context']==0x401000 and symbols['system_context_end']==0x401000+122880
    assert symbols['state']==symbols['system_context']+70112
    assert symbols['saved']==symbols['system_context']+79136
    assert symbols['adapter_request']==symbols['system_context']+79264
    assert roots['views']==physical['native_nonblock_views']==[
        dict(name='raw',address=symbols['syscall_top']-160,bytes=160,readonly=False),
        dict(name='context',address=0x401000,bytes=122880,readonly=False)]
    assert roots['sidecar']==dict(address=0x401000+119040,offset=119040,bytes=160,
        flags_bytes=64,transaction_offset=64,transaction_bytes=96)
    assert roots['raw_excludes_callback_return_and_saved_registers'] and roots['raw_excludes_all_native_call_frames']
    assert roots['roots_pairwise_disjoint'] and roots['context_excludes_all_four_active_stacks']
    assert binding['root_bytes']==[160,122880] and binding['sidecar_offset']==119040
    assert binding['sidecar_bytes']==160 and binding['transaction_bytes']==96
    assert binding['bridge_status_argument_bits']==32 and binding['bridge_status_register']=='r8d'
    assert binding['end_result_bits']==64 and binding['terminal_selector_u64']==16
    for field in ('all_original_frame_returns_pass_through_end','status_selection_after_end',
                  'transaction_before_original_provider','exactly_one_top_level_frame_interval',
                  'begin_refusal_skips_provider','original_provider_arguments_unchanged',
                  'same_whole_ordinary_object_has_two_exports','initial_sidecar_bytes_zero'):
        assert binding[field],field
    assert len(bytes.fromhex(binding['begin_argument_bytes_hex']))==24
    assert len(bytes.fromhex(binding['original_bridge_argument_bytes_hex']))==35
    assert len(bytes.fromhex(binding['end_argument_bytes_hex']))==27
    assert bytes.fromhex(binding['end_argument_bytes_hex']).startswith(bytes.fromhex('41 89 c0'))
    proof=built['syscall_exit_stack_proof']
    assert proof['schema']=='heptakernel.disk-init-syscall-exit-stack-proof.v3'
    assert proof['expected_nonblock_kind']==proof['actual_nonblock_kind']=='hia-nonblock-bracket-v1'
    assert proof['actual_callback_kind']=='hia-callback-observe-v1'
    assert proof['initial_stack_bytes']==224 and proof['native_regions']==97
    assert proof['configured_stack_bytes']==proof['evaluated_stack_bytes']==262144
    assert proof['minimum_capacity_multiple']==3 and proof['additional_reserve_bytes']==4096
    assert proof['required_stack_bytes']==3*proof['maximum_stack_bytes']+4096<=262144
    for name in ('begin','end'):
        amount=proof['nonblock_'+name+'_transitive_bound_bytes']
        assert amount>0 and proof['component_bounds']['nonblock_'+name]==224+8+amount
    return dict(linked_objects=97,static_native_call_sites=26,original_objects_preserved=95,
        component_report=native['nonblock_report'],binding=binding,containment=roots,
        syscall_stack_proof_sha256=sha(json.dumps(proof,sort_keys=True,separators=(',',':')).encode()))


def observe(output,built,fixture,machine,module):
    result=common.observe(output,built,fixture,machine,module,memory_oracle=oracle,qualify_metadata=False)
    symbols=built['physical_binding']['symbols'];_,get=common.memory_reader(machine,symbols)
    _,_,_,expected=common.predictions(machine,symbols,fixture,memory_oracle=oracle)
    rows=expected['rows'];program=fixture['program']
    context=get('system_context',oracle.CONTEXT_BYTES)
    assert expected['nonblock']==bytes(160) and expected['nonblock_tail']==bytes(122880-81920)
    support.compare(context[81920:],expected['nonblock_tail'],'complete extended context tail, including final NONBLOCK state')
    support.compare(context[oracle.SIDECAR:oracle.SIDECAR+160],expected['nonblock'],'all eight final OFD flags and complete idle transaction')
    assert all(row[1] is None for row in oracle.rw.decode_file_state(expected['state']).fds)
    assert all(row['signed_result']!=-14 for row in rows)
    def commands(command_number):
        return [row for row in rows if row['number']==72 and
                program['plan'][row['index']]['rsi']&0xffffffff==command_number]
    getters,setters=commands(3),commands(4)
    opening=[row for row in rows if row['opening']]
    io=[row for row in rows if row['number'] in (0,1,17,18)]
    summaries=[dict(index=row['index'],label=row['label'],number=row['number'],full_number=row['full_number'],
        result=row['signed_result'],canonical_provider_result=support.host.signed(row['provider_result']),
        original_argument=row['original_argument'],projected_argument=row['projected_argument'],
        projected_field=row['projected_field'],expected_nonblock_before=row['nonblock_before'],
        expected_nonblock_after=row['nonblock_after'],saved_hex=row['saved'].hex(),
        returned_registers_hex=row['registers'].hex(),user_snapshot_hex=row['snapshot'].hex(),
        packet_after_hex=row['packet_after'].hex(),private_request_hex=row['private_request'].hex(),
        state_before_sha256=sha(row['state_before']),state_after_sha256=sha(row['state_after']),
        owned_path=row['path_owned'],owned_io=row['owned_io']) for row in rows]
    support.write_json(Path(output)/'expected-nonblock-calls.json',summaries)
    (Path(output)/'observed-nonblock-sidecar.bin').write_bytes(context[oracle.SIDECAR:oracle.SIDECAR+160])
    result.update(fcntl_getfl_calls=len(getters),fcntl_setfl_calls=len(setters),
        fcntl_getfd_calls=len(commands(1)),fcntl_setfd_calls=len(commands(2)),
        fcntl_dupfd_cloexec_calls=len(commands(1030)),open_calls=len(opening),
        owned_open_calls=sum(row['path_owned'] for row in opening),
        owned_io_calls=sum(row['owned_io'] for row in io),
        actual_io_calls=len(io),dup_calls=sum(row['number']==32 for row in rows),
        dup2_calls=sum(row['number']==33 for row in rows),dup3_calls=sum(row['number']==292 for row in rows),
        close_range_calls=sum(row['number']==436 for row in rows),
        successful_setfl_calls=sum(row['signed_result']==0 for row in setters),
        failed_setfl_calls=sum(row['signed_result']<0 for row in setters),
        complete_nonblock_sidecar_bytes_compared=160,complete_extended_context_tail_bytes_compared=40960,
        expected_nonblock_source='independent request and canonical lifetime model',
        final_all_descriptors_closed=True,final_all_eight_ofd_flags_zero=True,final_all_96_transaction_bytes_zero=True,
        nonblock_projection_original_registers_restored=True,full_width_errno_returns_checked=True,
        shared_status_flags_checked_via_actual_returns=True,independent_descriptor_flags_checked=True,
        last_close_and_reopen_cannot_inherit_nonblock=True,
        nonblock_only_inplace_write_checked=program['variant']=='a',
        independent_description_write_not_append_checked=program['variant']=='b',
        complete_per_call_kernel_sidecar_observed=False,bracket_counts_are_not_instrumented=True,
        normal_owned_buffers_only=True,deliberate_guest_faults=0,live_guest_memory_modified=False,
        bounded_nonblock_qualified=True,nonblocking_devices_or_scheduling_qualified=False,
        exec_sidecar_lifetime_qualified=False,full_linux_acceptance='HOLD')
    support.write_json(Path(output)/'observations.json',result)
    return result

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
        report.update(status='FAIL',runtime_qualified=False,bounded_nonblock_qualified=False,
            nonblocking_devices_or_scheduling_qualified=False,error=repr(error));raise
    finally:save()
    return report



def prepare(output):
    """Assemble inputs and evaluate pure models without kernel or HIA execution."""
    output=Path(output);output.mkdir(parents=True,exist_ok=False)
    report=dict(schema='heptakernel.disk-init-nonblock-runtime-preparation.v1',
        status='FAIL',output=str(output),runtime_qualified=False,native_owner_calls=0,
        privileged_host_executions=0,guest_executions=0,results=[],full_linux_acceptance='HOLD')
    def save():support.write_json(output/'report.json',report)
    try:
        sources={Path(__file__).resolve(),Path(oracle.__file__).resolve(),
                 ROOT/'docs/native-disk-init-nonblock-runtime.md'}
        for module in tuple(sys.modules.values()):
            filename=getattr(module,'__file__',None)
            if filename:
                path=Path(filename).resolve()
                if path.is_relative_to(ROOT) and path.is_file():sources.add(path)
        identities={str(path.relative_to(ROOT)):support.identity(path) for path in sorted(sources)}
        for name,row in identities.items():
            target=output/'inputs'/name;target.parent.mkdir(parents=True,exist_ok=True)
            raw=(ROOT/name).read_bytes();assert sha(raw)==row['sha256'];target.write_bytes(raw)
        tools={name:support.identity(executable(name)) for name in ('as','ld','objdump')}
        tools['python']=support.identity(Path(sys.executable).resolve())
        frozen=time.monotonic_ns()
        report.update(source_inputs=identities,tools=tools,all_inputs_frozen_monotonic_ns=frozen)
        initial=pmm_observer.reference.reference([(0,64*1024*1024,1,1)],[],kernel_start=0x100000,kernel_end=0x300000)
        claimed=pmm_observer.claim_reference.reference(initial)
        for variant in ('a','b'):
            case=output/variant;case.mkdir()
            program=oracle.user_program(case/'program',frozen,variant);files={}
            for name,size,stride in (('alpha',2399,37),('beta',3073,43)):
                path=case/(name+'.bin');payload=bytes((i*stride+17)&255 for i in range(size));path.write_bytes(payload)
                files['/vfs/'+name+'.bin']=dict(payload_path=str(path),size=size,sha256=sha(payload))
            expected=oracle.expected(dict(program=program,files=files),initial,claimed)
            rows=expected['rows'];memory=expected['memory']
            (case/'expected-initial-user-pages.bin').write_bytes(bytes(memory.initial[support.STACK])+
                bytes(memory.initial[support.CODE])+memory.data())
            for name in ('state','context','private_request','planner_request','plan','path_request','path_plan','nonblock','nonblock_tail'):
                (case/('expected-'+name.replace('_','-')+'.bin')).write_bytes(expected[name])
            summary=[dict(index=row['index'],label=row['label'],number=row['number'],result=row['signed_result'],
                nonblock_before=row['nonblock_before'],nonblock_after=row['nonblock_after'],
                projected_field=row['projected_field'],original_argument=row['original_argument'],
                projected_argument=row['projected_argument'],registers_hex=row['registers'].hex(),
                snapshot_hex=row['snapshot'].hex(),saved_hex=row['saved'].hex(),
                packet_after_hex=row['packet_after'].hex(),private_request_hex=row['private_request'].hex(),
                state_before_sha256=sha(row['state_before']),state_after_sha256=sha(row['state_after'])) for row in rows]
            support.write_json(case/'expected-calls.json',summary)
            assert support.identity(program['path'])=={key:program[key] for key in ('path','bytes','sha256')}
            for key in ('source','object','linked','syscall_plan','pathname_inputs'):
                assert support.identity(program[key]['path'])==program[key]
            for item in files.values():
                payload=Path(item['payload_path']).read_bytes()
                assert len(payload)==item['size'] and sha(payload)==item['sha256']
            assert len(rows)==(36 if variant=='a' else 37) and not any(expected['vm'].frames)
            assert expected['nonblock']==bytes(160) and not any(expected['nonblock_tail'])
            result=dict(variant=variant,status='PASS',calls=len(rows),code_bytes=program['code_bytes'],
                program=program,files=files,errno_returns=sum(row['signed_result']<0 for row in rows),
                owned_open_calls=sum(row['opening'] and row['path_owned'] for row in rows),
                owned_io_calls=sum(row['owned_io'] for row in rows),
                expected_final_sidecar_sha256=sha(expected['nonblock']),
                normal_owned_buffers_only=True,no_anonymous_mapping_changes=True)
            support.write_json(case/'report.json',result);report['results'].append(result);save()
        for name,row in identities.items():
            assert support.identity(ROOT/name)==row
            assert sha((output/'inputs'/name).read_bytes())==row['sha256']
        for row in tools.values():assert support.identity(row['path'])==row
        report.update(status='PASS',planned_boots=4,planned_syscall_returns=146,
            all_sources_tools_and_inputs_reread=True,preparation_is_not_native_or_guest_qualification=True)
    except BaseException as error:report.update(status='FAIL',error=repr(error));raise
    finally:save()
    print(json.dumps(dict(status=report['status'],planned_boots=4,planned_returns=146,
        guest_executions=0,native_owner_calls=0),sort_keys=True))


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
    built=support.runtime.verify_runtime(args.runtime_report)
    binding=require_runtime(built)
    output=args.output;output.mkdir(parents=True,exist_ok=False)
    report=dict(schema='heptakernel.disk-init-nonblock-runtime-qualification.v1',status='FAIL',output=str(output),
        runtime_report=support.identity(args.runtime_report),runtime_image=built['executable']['image'],
        runtime_qualified=False,bounded_nonblock_qualified=False,development_filtered=args.smoke,
        results=[],source_inputs={},tools={},native_nonblock_binding=binding,
        one_runtime_image_for_all_cases=True,user_program_is_normal_disk_input=True,
        live_guest_memory_modified=False,external_readonly_qmp_observation=True,
        privileged_host_executions=0,runtime_test_oracle=False,runtime_syscall_quota=False,
        deliberate_guest_faults=0,nonblocking_devices_or_scheduling_qualified=False,
        exec_sidecar_lifetime_qualified=False,general_linux_compatibility_qualified=False,
        full_linux_acceptance='HOLD')
    def save():support.write_json(output/'report.json',report)
    try:
        paths=set(ordinary.source_paths())|{ROOT/'docs/native-disk-init-nonblock-runtime.md'}
        sources={str(path.relative_to(ROOT)):support.identity(path) for path in sorted(paths)}
        for path in (Path(__file__).resolve(),Path(oracle.__file__).resolve()):
            assert str(path.relative_to(ROOT)) in sources
        for name,row in sources.items():
            target=output/'inputs'/name;target.parent.mkdir(parents=True,exist_ok=True)
            raw=(ROOT/name).read_bytes();assert sha(raw)==row['sha256'];target.write_bytes(raw)
        tools={name:support.identity(executable(name)) for name in ('as','ld','objdump')}
        tools.update(python=support.identity(Path(sys.executable).resolve()),
                     qemu=support.identity(args.qemu),qemu_binary=support.identity(args.qemu_binary))
        for name in ('mke2fs','debugfs','e2fsck'):tools[name]=support.identity(fixture_tools.executable(name))
        assert tools['qemu_binary']['sha256']==QEMU_SHA256
        commands=[];version=command(output,'qemu-version',[args.qemu,'--version'],commands).decode()
        assert '10.0.13' in version
        frozen=time.monotonic_ns();assert frozen>built['image_frozen_monotonic_ns']
        report.update(source_inputs=sources,tools=tools,commands=commands,all_inputs_frozen_monotonic_ns=frozen,
            program_generation_after_input_freeze=True)
        support.write_json(output/'runtime-build-reference.json',dict(report=report['runtime_report'],image=report['runtime_image'],
            manifest=built['artifact_manifest'],external_native_artifacts_must_accompany_capsule=True))
        save()
        cases=[dict(name=board+'-'+variant,board=board,variant=variant,kind='positive',
            ram_mib=64 if variant=='a' else 32,block_size=1024 if variant=='a' else 4096,
            module_bytes=0 if variant=='a' else 1024) for board in ('pc','q35') for variant in ('a','b')]
        if args.smoke:cases=cases[:1]
        for case in cases:
            report['results'].append(run_case(output/case['name'],case,args,built,frozen));save()
        ordinary.verify_inputs(report)
        observations=[row['observations'] for row in report['results']]
        fields=('actual_syscalls','completed_returns','fcntl_getfl_calls','fcntl_setfl_calls',
            'fcntl_getfd_calls','fcntl_setfd_calls','fcntl_dupfd_cloexec_calls','open_calls',
            'owned_open_calls','owned_io_calls','actual_io_calls','dup_calls','dup2_calls',
            'dup3_calls','close_range_calls','successful_setfl_calls','failed_setfl_calls',
            'errno_returns','complete_return_register_bytes_compared','exact_intermediate_snapshot_bytes',
            'complete_initial_user_frame_bytes_compared','complete_anonymous_physical_bytes_compared',
            'complete_vfs_context_bytes_compared','whole_vm_publication_bytes_compared',
            'complete_nonblock_sidecar_bytes_compared','complete_extended_context_tail_bytes_compared')
        totals={name:sum(row[name] for row in observations) for name in fields}
        if not args.smoke:
            assert len(observations)==4 and totals['actual_syscalls']==totals['completed_returns']==146
            assert totals['complete_nonblock_sidecar_bytes_compared']==640
            assert totals['complete_extended_context_tail_bytes_compared']==163840
            assert totals['complete_anonymous_physical_bytes_compared']==0
            assert all(totals[name]>0 for name in ('fcntl_getfl_calls','fcntl_setfl_calls','fcntl_getfd_calls',
                'fcntl_setfd_calls','fcntl_dupfd_cloexec_calls','dup_calls','dup2_calls','dup3_calls','close_range_calls',
                'successful_setfl_calls','failed_setfl_calls','owned_open_calls','owned_io_calls'))
            assert sum(row['nonblock_only_inplace_write_checked'] for row in observations)==2
            assert sum(row['independent_description_write_not_append_checked'] for row in observations)==2
        assert require_runtime(support.runtime.verify_runtime(args.runtime_report))==binding
        report.update(status='PASS',runtime_qualified=not args.smoke,bounded_nonblock_qualified=not args.smoke,
            boots=len(observations),**totals,final_all_descriptors_closed=True,final_sidecars_all_zero=True,
            original_usercopy_capture_and_provider_bytes_preserved=True,unchanged_callback_stack_policy=True,
            complete_per_call_kernel_sidecar_observed=False,all_sources_tools_runtime_and_disk_inputs_reread=True,
            artifact_manifest=artifact_manifest(output))
        ordinary.verify_inputs(report)
    except BaseException as error:
        report.update(status='FAIL',runtime_qualified=False,bounded_nonblock_qualified=False,error=repr(error));raise
    finally:save()
    print(json.dumps({key:report.get(key) for key in ('status','boots','actual_syscalls','fcntl_getfl_calls',
        'fcntl_setfl_calls','complete_nonblock_sidecar_bytes_compared','bounded_nonblock_qualified')},sort_keys=True))


if __name__=='__main__':main()
