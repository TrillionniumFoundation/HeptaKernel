#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Qualify owned preadv2/pwritev2 buffers with normal disk programs and real returns.

One frozen image runs all workloads. External QMP only observes and stops it;
complete user pages, owned physical pages, allocator, VFS graph and register
records are compared with Python models built from ordinary disk inputs.
"""
from __future__ import annotations
import argparse,json,secrets,sys,time
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit('Owned piov2 qualification requires assertions')
import disk_init_runtime_support as support
import disk_init_owned_piov2_runtime_support as oracle
import test_disk_init_owned_stat_runtime as common
import test_disk_init_runtime as ordinary
import disk_init_pmm_observer as pmm_observer
import ext2_fixture_support as fixture_tools
from test_x86_virtio_blk_legacy import QEMU_SHA256,artifact_manifest,command,executable
ROOT,sha=support.ROOT,support.sha


def observe(output,built,fixture,machine,module):
    result=common.observe(output,built,fixture,machine,module,memory_oracle=oracle,qualify_metadata=False)
    _,_,_,expected=common.predictions(machine,built['physical_binding']['symbols'],fixture,memory_oracle=oracle)
    _,get=common.memory_reader(machine,built['physical_binding']['symbols'])
    outer=get('system_context',oracle.layout.CONTEXT_BYTES)
    support.compare(outer[oracle.layout.VM_CONTEXT_BYTES:],expected['vector_scratch'],'complete vector and RWF scratch including untouched suffix')
    rows=expected['rows'];vectored=[r for r in rows if r['vector']]
    assert all(r['number'] in (327,328) for r in vectored)
    assert all(r['state_before'][8992:]==r['state_after'][8992:] for r in vectored)
    assert all(r['state_before'][:768]==r['state_after'][:768] for r in vectored if int.from_bytes(r['saved'][64:72],'little')!=oracle.MASK)
    assert all(r['state_before'][416+i*48:424+i*48]==r['state_after'][416+i*48:424+i*48] for r in vectored for i in range(8))
    events=[e for r in vectored for e in r['vector_events']]
    imports=[e for e in events if e['kind']=='import'];payloads=[e for e in events if e['kind']=='payload']
    summaries=[]
    for row in vectored:
        facts=row['vector_facts'];captured=facts['imported']
        summaries.append(dict(index=row['index'],label=row['label'],number=row['number'],result=row['signed_result'],
            imported_total=captured.total if captured else None,imported_vectors=len(captured.vectors) if captured else 0,
            target=facts['target'],copied=facts['copied'],sparse_fault=facts['sparse_fault'],events=row['vector_events'],
            saved_hex=row['saved'].hex(),registers_hex=row['registers'].hex(),snapshot_hex=row['snapshot'].hex(),
            state_before_sha256=sha(row['state_before']),state_after_sha256=sha(row['state_after']),
            scratch_before_sha256=sha(row['vector_scratch_before']),scratch_after_sha256=sha(row['vector_scratch_after'])))
    support.write_json(Path(output)/'expected-piov2-calls.json',summaries)
    scratch=Path(output)/'expected-piov2-scratch.bin';scratch.write_bytes(expected['vector_scratch'])
    noncontiguous=lambda e:len(e['segments'])==2 and e['segments'][1][1]!=e['segments'][0][1]+4096
    result.update(vector_calls=len(vectored),preadv2_calls=sum(r['number']==327 for r in vectored),pwritev2_calls=sum(r['number']==328 for r in vectored),
        vector_errno_returns=sum(r['signed_result']<0 for r in vectored),
        vector_import_calls=len(imports),vector_import_bytes=sum(max(0,e['copied']) for e in imports),
        vector_payload_calls=len(payloads),vector_payload_bytes=sum(max(0,e['copied']) for e in payloads),
        vector_owned_terminal_calls=sum(not e['legacy'] and e['copied']>=0 for e in events),
        vector_owned_terminal_bytes=sum(max(0,e['copied']) for e in events if not e['legacy']),
        vector_legacy_copy_calls=sum(e['legacy'] for e in events),
        vector_legacy_copy_bytes=sum(max(0,e['copied']) for e in events if e['legacy']),
        vector_import_noncontiguous_transfers=sum(noncontiguous(e) for e in imports),
        vector_payload_noncontiguous_transfers=sum(noncontiguous(e) for e in payloads),
        vector_legacy_payload_fragments=sum(e['legacy'] for e in payloads),
        complete_1024_vector_imports=sum(r['imported_vectors']==1024 for r in summaries),
        vector_partial_results=sum(0<r['copied']<r['target'] for r in summaries),
        sparse_zero_prefix_effects=sum(r['sparse_fault'] for r in summaries),
        complete_vector_scratch_bytes_compared=len(expected['vector_scratch']),expected_vector_scratch=support.identity(scratch),
        complete_outer_context_suffix_compared=True,legacy_vm_prefix_loan_bound=True,
        complete_per_call_kernel_state_observed=False,
        expected_explicit_descriptor_and_ofd_graphs_unchanged=True,expected_ofd_flags_always_unchanged=True,
        actual_cursor_observation_calls=sum(r['number']==8 and int.from_bytes(r['saved'][40:48],'little')==1 for r in rows),
        negative_explicit_offset_calls=sum(oracle.vectors.SIGNED_MAX<int.from_bytes(r['saved'][64:72],'little')<oracle.MASK for r in vectored),
        current_offset_vector_calls=sum(int.from_bytes(r['saved'][64:72],'little')==oracle.MASK for r in vectored),
        actual_status_flag_observation_calls=sum(r['number']==72 and int.from_bytes(r['saved'][32:40],'little')&0xffffffff==3 for r in rows),
        explicit_offset_saved_byte=64,raw_r8_high_argument_preserved=True,
        native_copied_bytes=sum(max(0,e['copied']) for e in payloads),
        independent_word_import_oracle_agrees_with_byte_scratch_oracle=True,
        original_native_scalar_provider_objects_reused=True,full_width_errno_returns_checked=True,
        bounded_owned_piov2_qualified=True,path_input_owned_usercopy_qualified=False,
        general_usercopy_or_linux_compatibility_qualified=False)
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
        report.update(status='FAIL',runtime_qualified=False,bounded_owned_piov2_qualified=False,
            error=repr(error));raise
    finally:save()
    return report


def prepare(output):
    output=Path(output);output.mkdir(parents=True,exist_ok=False)
    frozen=time.monotonic_ns()
    initial=pmm_observer.reference.reference([(0,64*1024*1024,1,1)],[],kernel_start=0x100000,kernel_end=0x300000)
    claimed=pmm_observer.claim_reference.reference(initial);results=[]
    for variant in ('a','b','c','d'):
        case=output/variant;case.mkdir();program=oracle.user_program(case/'program',frozen,variant);files={}
        for name,size,stride in (('alpha',2399,37),('beta',3073,43)):
            path=case/(name+'.bin');payload=bytes((i*stride+17)&255 for i in range(size));path.write_bytes(payload)
            files['/vfs/'+name+'.bin']=dict(payload_path=str(path),size=size,sha256=sha(payload))
        expected=oracle.expected(dict(program=program,files=files),initial,claimed)
        rows=expected['rows'];result=dict(variant=variant,status='PASS',calls=len(rows),code_bytes=program['code_bytes'],
            vector_calls=sum(r['vector'] for r in rows),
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
    built=support.runtime.verify_runtime(args.runtime_report)
    assert built['status']=='BUILT' and built['runtime_qualified'] is False
    assert built['native']['linked_object_count']==support.runtime.profile(built).NATIVE_OBJECT_COUNT and built['native']['usercopy_frame']['binding']['contract']['vectored_syscalls']==[19,20,295,296,327,328]
    assert built['owned_usercopy_rwf_vectored_syscalls']==[327,328] and built['owned_usercopy_outer_context_bytes']==122880
    records=built['native']['usercopy_frame']['native']['contract']['records']
    for name,parameters in (('vfs_read_stage',[6,7,7]),('native_vfs_write_commit',[7,7,7])):
        imported=[r for r in records if r['kind']==1 and r['name']==name];assert len(imported)==1
        assert (imported[0]['parameters'],imported[0]['result'],imported[0]['effects'])==(parameters,1,14)
    output=args.output;output.mkdir(parents=True,exist_ok=False)
    report=dict(schema='heptakernel.disk-init-owned-piov2-runtime-qualification.v1',status='FAIL',output=str(output),
        runtime_report=support.identity(args.runtime_report),runtime_image=built['executable']['image'],runtime_qualified=False,
        bounded_owned_piov2_qualified=False,development_filtered=args.smoke,results=[],source_inputs={},tools={},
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
            for board in ('pc','q35') for variant in ('a','b','c','d')]
        if args.smoke:cases=cases[:1]
        for case in cases:report['results'].append(run_case(output/case['name'],case,args,built,frozen));save()
        ordinary.verify_inputs(report);observations=[r['observations'] for r in report['results']]
        totals={name:sum(r[name] for r in observations) for name in ('actual_syscalls','completed_returns',
            'vector_calls','preadv2_calls','pwritev2_calls','actual_cursor_observation_calls','actual_status_flag_observation_calls','current_offset_vector_calls','negative_explicit_offset_calls','vector_errno_returns','vector_import_calls','vector_import_bytes',
            'vector_payload_calls','vector_payload_bytes','vector_import_noncontiguous_transfers',
            'vector_owned_terminal_calls','vector_owned_terminal_bytes','vector_legacy_copy_calls','vector_legacy_copy_bytes',
            'vector_payload_noncontiguous_transfers','vector_legacy_payload_fragments','complete_1024_vector_imports',
            'vector_partial_results','sparse_zero_prefix_effects','complete_vector_scratch_bytes_compared',
            'native_copied_bytes','errno_returns','complete_return_register_bytes_compared',
            'exact_intermediate_snapshot_bytes','complete_initial_user_frame_bytes_compared',
            'complete_anonymous_physical_bytes_compared','complete_vfs_context_bytes_compared','whole_vm_publication_bytes_compared')}
        if not args.smoke:
            assert len(observations)==8 and totals['actual_syscalls']==totals['completed_returns']==2*sum(len(oracle.plan(v)) for v in ('a','b','c','d'))
            assert all(totals[name]>0 for name in ('preadv2_calls','pwritev2_calls','vector_import_noncontiguous_transfers',
                'vector_payload_noncontiguous_transfers','complete_1024_vector_imports','vector_partial_results','sparse_zero_prefix_effects',
                'current_offset_vector_calls','actual_status_flag_observation_calls'))
        report.update(status='PASS',runtime_qualified=not args.smoke,bounded_owned_piov2_qualified=not args.smoke,
            boots=len(observations),**totals,all_anonymous_pages_released=True,initial_six_frames_retained=True,
            all_transferred_physical_pages_observed_in_full=True,complete_outer_context_suffix_compared=True,
            all_sources_tools_runtime_and_disk_inputs_reread=True,artifact_manifest=artifact_manifest(output))
        ordinary.verify_inputs(report)
    except BaseException as error:
        report.update(status='FAIL',runtime_qualified=False,bounded_owned_piov2_qualified=False,
            error=repr(error));raise
    finally:save()
    print(json.dumps({key:report.get(key) for key in ('status','boots','actual_syscalls','vector_calls','vector_import_bytes','vector_payload_bytes','bounded_owned_piov2_qualified')}))

if __name__=='__main__':main()

