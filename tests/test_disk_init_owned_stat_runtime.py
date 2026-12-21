#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Observe owned-output stat/lstat/newfstatat through four boots of one image.
QMP only reads, stops and quits. Expected owners and bytes derive independently.
"""
from __future__ import annotations
import argparse,collections,json,re,secrets,sys,time
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit('Owned metadata qualification requires assertions')
_here=Path(__file__).resolve();_root=_here.parents[1]
if not (_root/'tests/disk_init_runtime_support.py').is_file():_root=_root/'HeptaKernel'
assert (_root/'tests/disk_init_runtime_support.py').is_file(),_root
sys.path[:0]=[str(_root/'tests'),str(_root/'tools')]
import disk_init_runtime_support as support
import disk_init_pmm_observer as pmm_observer
import disk_init_owned_stat_runtime_support as oracle
import test_disk_init_runtime as ordinary
import ext2_fixture_support as fixture_tools
from test_x86_virtio_blk_legacy import QEMU_SHA256,artifact_manifest,command,executable
ROOT,sha,words=support.ROOT,support.sha,support.words


def memory_reader(machine,symbols):
    row=machine['dumps']['kernel-memory'];data=Path(row['file']['path']).read_bytes()
    assert row['address']==symbols['__kernel_start'] and len(data)==row['bytes'] and sha(data)==row['file']['sha256']
    def at(address,size):
        offset=address-row['address'];assert 0<=offset and offset+size<=len(data)
        return data[offset:offset+size]
    def get(name,size):return at(symbols[name],size)
    return at,get


def predictions(machine,symbols,fixture,*,memory_oracle=oracle):
    _,get=memory_reader(machine,symbols)
    low=Path(machine['dumps']['low-memory']['file']['path']).read_bytes()
    extra=Path(machine['dumps']['extra-metadata']['file']['path']).read_bytes()
    loader=pmm_observer.parse_handoff(low,extra,get('boot_request',32),get('boot_work',16384),True)
    initial,claimed=pmm_observer.expected_user_memory(loader,symbols)
    return loader,initial,claimed,memory_oracle.expected(fixture,initial,claimed)


def frame_dumper(fixture,*,memory_oracle=oracle):
    def dump(monitor,machine,symbols,output):
        loader,initial,claimed,expected=predictions(machine,symbols,fixture,memory_oracle=memory_oracle)
        # Capture before asserting final allocator state, preserving failure evidence.
        for name,physical in zip(support.USER_FRAME_NAMES,claimed['physical_pages'],strict=True):
            label='allocated-user-'+name
            machine['dumps'][label]=monitor.dump(physical,4096,Path(output)/(label+'.bin'))
        machine['user_memory_dump_prediction']=dict(physical_pages=claimed['physical_pages'],bytes=24576,
            from_actual_loader_records_and_independent_allocator=True,from_native_claim_receipt=False)
        pages=sorted(expected['vm'].contents)
        for physical in pages:
            label=f'owned-stat-anonymous-{physical:08x}'
            machine['dumps'][label]=monitor.dump(physical,4096,Path(output)/(label+'.bin'))
        machine['owned_stat_page_prediction']=dict(initial_frames=claimed['physical_pages'],anonymous_frames=pages,
            actual_loader_rows=loader['rows'],actual_loader_modules=loader['modules'],original_metadata_sha256=sha(initial['metadata']),
            from_requests_and_independent_allocator=True,from_native_reply_or_page_tables=False,includes_freed_pages_with_retained_contents=True)
    return dump


def observe(output,built,fixture,machine,module=None,*,memory_oracle=oracle,qualify_metadata=True):
    output=Path(output);symbols=built['physical_binding']['symbols'];at,get=memory_reader(machine,symbols)
    for row in machine['dumps'].values():
        raw=Path(row['file']['path']).read_bytes();assert len(raw)==row['bytes'] and sha(raw)==row['file']['sha256']
    loader,initial,claimed,expected=predictions(machine,symbols,fixture,memory_oracle=memory_oracle)
    memory,vm,rows=expected['memory'],expected['vm'],expected['rows'];last=rows[-1]
    compare=support.compare;program=fixture['program']
    low=Path(machine['dumps']['low-memory']['file']['path']).read_bytes()
    extra=Path(machine['dumps']['extra-metadata']['file']['path']).read_bytes()
    pmm=pmm_observer.observe_pmm(get,symbols,low,extra,True);assert pmm['physical_pages']==claimed['physical_pages']
    mapping,paging=support.observe_paging(get,symbols,built['physical_binding'],True,machine['cpu'],
        physical_pages=claimed['physical_pages'],claim_receipt=claimed['receipt'],loader_alias_retired=True,
        anonymous_initialized=True,anonymous_expected=expected['anonymous'])
    assert paging['anonymous_memory']['live_pages']==0
    allocated=support.observe_allocated_user_memory(machine,pmm,expected_stack=bytes(memory.initial[support.STACK]),
        expected_code=bytes(memory.initial[support.CODE]),expected_data=memory.data())
    anonymous_records=[]
    for physical,wanted in sorted(vm.contents.items()):
        row=machine['dumps'][f'owned-stat-anonymous-{physical:08x}'];assert row['address']==physical and row['bytes']==4096
        actual=Path(row['file']['path']).read_bytes();compare(actual,wanted,f'whole independently predicted anonymous page {physical:#x}')
        anonymous_records.append(dict(physical=physical,bytes=4096,sha256=sha(actual),final_owner_released=True,complete_contents_compared=True))
    compare(get('frame_bridge_context',13712),expected['context'],'complete original VFS frame context and staging')
    compare(get('state',9024),expected['state'],'complete canonical descriptor/OFD/inode state')
    compare(get('user_first',4096),bytes(memory.legacy[:4096]),'complete legacy copy window')
    compare(get('user_second',4096),bytes(4096),'legacy neighbour untouched')
    context=get('system_context',81920)
    compare(context[oracle.PRIVATE_REQUEST:oracle.PRIVATE_REQUEST+136],expected['private_request'],'complete original private request and retained zero suffix')
    compare(context[oracle.PLANNER_REQUEST:oracle.PLANNER_REQUEST+64],expected['planner_request'],'last complete ordinary planner request')
    compare(context[oracle.PLAN:oracle.PLAN+192],expected['plan'],'last complete owner-derived copy plan')
    compare(context[oracle.PATH_REQUEST:oracle.PATH_REQUEST+64],expected['path_request'],'independent pathname request retained')
    compare(context[oracle.PATH_PLAN:oracle.PATH_PLAN+192],expected['path_plan'],'independent pathname plan retained')
    compare(context[oracle.PATH_PLAN+192:],bytes(81920-oracle.PATH_PLAN-192),'unused composite-context tail retained')
    compare(get('saved',128),last['saved'],'full original saved syscall registers')
    compare(get('adapter_request',16),words(1,last['result']),'full-width return request')
    compare(get('process_state',32),bytes(32),'original live process ownership')
    compare(get('captured_frame',8),words(symbols['syscall_top']-160),'captured frame owner')
    compare(at(symbols['syscall_top']-160,160),last['frame'],'complete raw return frame')
    diagnostic=[0]*32;diagnostic[0]=int.from_bytes(b'HDKINIT1','little');diagnostic[1]=1;diagnostic[2]=11
    diagnostic[4]=diagnostic[5]=len(rows);diagnostic[6]=diagnostic[7]=1;diagnostic[8]=2;diagnostic[9]=1
    diagnostic[10]=diagnostic[11]=5;diagnostic[12]=diagnostic[13]=1;diagnostic[14]=last['result'];diagnostic[16]=diagnostic[18]=1
    diagnostic[20]=program['bytes'];diagnostic[21]=program['entry'];diagnostic[22]=support.USER_RSP
    diagnostic[23]=symbols['syscall_top']-224;diagnostic[24]=diagnostic[25]=symbols['syscall_top']-160
    diagnostic[26]=5;diagnostic[29]=symbols['boot_top'];diagnostic[30]=1
    compare(get('runtime_state',256),words(*diagnostic),'complete runtime diagnostics')
    retirement=support.observe_loader_alias_retire(get,symbols,machine['cpu'],calls=1,retired=True)
    timer=support.observe_timer(get,symbols,True,cpu=machine['cpu']);support.observe_stop_report(get,False)
    user_context=support.observe_user_context(get,symbols,program,True)
    descriptors=support.observe_descriptors(get,symbols,True);activation=support.observe_activation(get,symbols,machine['cpu'])
    boot=Path(built['executable']['image']['path']).read_bytes();immutable=0
    for segment in support.elf(boot)['segments']:
        if segment['type']==1 and segment['flags']==5:
            compare(at(segment['physical'],segment['file_bytes']),boot[segment['offset']:segment['offset']+segment['file_bytes']],
                'complete immutable runtime text and readonly data');immutable+=segment['file_bytes']
    disk=Path(fixture['image']).read_bytes();snapshot_row=machine['dumps']['snapshot-reservation']
    snapshot=Path(snapshot_row['file']['path']).read_bytes();disk_at=support.IMAGE-snapshot_row['address']
    compare(snapshot[disk_at:disk_at+len(disk)],disk,'complete unchanged disk snapshot')
    if module is not None:
        assert len(loader['modules'])==1
        compare(Path(machine['dumps']['module-0']['file']['path']).read_bytes(),Path(module).read_bytes(),'complete loader module retained')
    else:assert not loader['modules']
    cpu=machine['cpu'];assert machine['stopped_reason']=='user-owned-pause-loop'
    assert (cpu['cpl'],cpu['cs'],cpu['ss'],cpu['gs'],cpu['rsp'],cpu['hlt'],cpu['efer'])==(3,0x43,0x3b,0x3b,support.USER_RSP,0,0xd01)
    assert cpu['cr3']==symbols['pml4'] and cpu['cr2']==0 and not cpu['smm']
    assert cpu['cr0']&0x80010001==0x80010001 and cpu['cr4']&0x20 and not cpu['cr4']&0x211000
    assert cpu['rfl']&0x200 and not cpu['rfl']&0x400
    assert program['symbols']['user_pause']<=cpu['rip']<program['symbols']['user_pause_end']
    assert cpu['rax']==program['token'] and (output/'debug.log').read_bytes()==b''
    hardware=(output/'hardware.log').read_text()
    assert not re.findall(r'^\s*\d+: v=0e e=[0-9a-f]+ i=\d+ cpl=\d+ ',hardware,re.I|re.M),'bounded copies must not enter a page-fault handler'
    summaries=[dict(index=r['index'],label=r['label'],number=r['number'],full_number=r['full_number'],result=r['signed_result'],
        owned_stat=r['owned_stat'],metadata_result=r['metadata_result'],planner_result=r['planner_result'],
        admitted=r['admitted'],copied=r['copied'],segments=r['segments'],registers_hex=r['registers'].hex(),
        snapshot_hex=r['snapshot'].hex(),snapshot_slot=r['snapshot_slot'],snapshot_address=r['snapshot_address'],
        stat_record_hex=None if r['stat_record'] is None else r['stat_record'].hex(),copy_window_hash=r['copy_hash'],
        state_before_sha256=sha(r['state_before']),state_after_sha256=sha(r['state_after']),
        stage_before_sha256=sha(r['stage_before']),stage_after_sha256=sha(r['stage_after']),
        private_request_hex=r['private_request'].hex(),plan_before_hex=r['plan_before'].hex(),plan_after_hex=r['plan_after'].hex(),
        packet_before_hex=r['packet_before'].hex(),packet_after_hex=r['packet_after'].hex(),output_address=r['output_address'],
        legacy_before_sha256=sha(r['legacy_before']),legacy_after_sha256=sha(r['legacy_after']),
        path_owned=r['path_owned'],path_address=r['path_address'],path_copied=r['path_copied'],path_segments=r['path_segments'],
        path_request_hex=r['path_request'].hex(),path_plan_hex=r['path_plan_after'].hex()) for r in rows]
    support.write_json(output/'expected-calls.json',summaries)
    support.write_json(output/'expected-memory.json',dict(actual_loader_rows=loader['rows'],actual_loader_modules=loader['modules'],
        initial_physical_frames=claimed['physical_pages'],anonymous_frames=anonymous_records,transactions=vm.history,
        final_state=expected['anonymous']['state'],final_book=expected['anonymous']['book'],final_tables=expected['anonymous']['tables']))
    stat_rows=[r for r in rows if r['metadata']];owned=[r for r in stat_rows if r['owned_stat']]
    copied_rows=[r for r in owned if r['copied'] is not None and r['copied']>0]
    successful=[r for r in stat_rows if r['result']==0]
    path_rows=[r for r in stat_rows if r['path_owned']]
    result=dict(status='PASS',actual_syscalls=len(rows),completed_returns=len(rows),
        metadata_calls=len(stat_rows),owned_stat_calls=len(owned),legacy_metadata_calls=len(stat_rows)-len(owned),
        stat_calls=sum(r['number']==4 for r in stat_rows),lstat_calls=sum(r['number']==6 for r in stat_rows),
        newfstatat_calls=sum(r['number']==262 for r in stat_rows),
        owned_pathname_calls=len(path_rows),pathname_copied_bytes=sum(r['path_copied'] or 0 for r in path_rows),
        pathname_two_segment_transfers=sum(len(r['path_segments'])==2 for r in path_rows),
        pathname_noncontiguous_transfers=sum(len(r['path_segments'])==2 and r['path_segments'][1][1]!=r['path_segments'][0][1]+4096 for r in path_rows),
        pathname_short_captures=sum(r['path_copied'] is not None and r['path_copied']<64 for r in path_rows),
        owned_pathname_successes=sum(r['result']==0 for r in path_rows),
        owned_pathname_legacy_outputs=sum(support.COPY<=r['output_address']<support.COPY+4096 for r in path_rows),
        successful_metadata_calls=len(successful),native_copied_bytes=sum(r['copied'] for r in copied_rows),
        actual_positive_transfers=len(copied_rows),partial_metadata_transfers=sum(r['copied']<oracle.STAT_BYTES for r in copied_rows),
        zero_prefix_refusals=sum(r['copied']==0 for r in owned),metadata_refusals=sum(r['metadata_result']<0 for r in owned),
        planner_refusals=sum(r['planner_result'] is not None and r['planner_result']<0 for r in owned),
        two_segment_transfers=sum(len(r['segments'])==2 and bool(r['copied']) for r in owned),
        noncontiguous_two_segment_transfers=sum(len(r['segments'])==2 and r['segments'][1][1]!=r['segments'][0][1]+4096 for r in owned),
        errno_returns=sum(r['signed_result']<0 for r in rows),
        errno_counts=dict(collections.Counter(str(r['signed_result']) for r in rows if r['signed_result']<0)),
        complete_stat_record_bytes_compared=oracle.STAT_BYTES*len(successful),
        complete_return_register_bytes_compared=160*len(rows),exact_intermediate_snapshot_bytes=sum(len(r['snapshot']) for r in rows),
        complete_initial_user_frame_bytes_compared=24576,complete_anonymous_physical_bytes_compared=4096*len(vm.contents),
        complete_vfs_context_bytes_compared=13712,complete_private_request_bytes_compared=136,complete_plan_bytes_compared=192,
        whole_vm_publication_bytes_compared=128+544+8192+4096,immutable_runtime_bytes_compared=immutable,whole_disk_snapshot_bytes_compared=len(disk),
        original_integer_registers_preserved=True,legacy_copy_window_retained=True,expected_physical_addresses_from_loader_and_requests=True,
        native_allocation_results_or_pte_bytes_used_as_expected=False,all_anonymous_pages_released=True,initial_six_frames_retained=True,
        all_transferred_physical_pages_observed_in_full=True,actual_supervisor_page_faults=0,permission_failures_checked_before_data_access=True,
        stat_abi_from_independent_specification=qualify_metadata,canonical_state_compared_at_final_observation=True,
        file_cursor_checked_via_seek_returns=True,complete_per_call_kernel_state_observed=False,
        full_stat_required_for_zero_return=qualify_metadata,partial_prefix_retained_with_efault=qualify_metadata,
        complete_metadata_packet_restore_checked=qualify_metadata,only_selected_legacy_output_record_changes=qualify_metadata,
        complete_stage_snapshot_and_metadata_tail_checked=qualify_metadata,
        fault_recovery_qualified=False,path_metadata_output_usercopy_qualified=qualify_metadata,
        path_input_owned_usercopy_qualified=qualify_metadata and program['variant'] in ('c','d'),general_usercopy_or_linux_compatibility_qualified=False,
        native_pmm=pmm,native_user_paging=paging,physical_mapping=mapping,allocated_user_memory=allocated,native_loader_alias_retire=retirement,
        native_user_context=user_context,descriptor_tables=descriptors,native_descriptor_activation=activation,native_timer=timer,full_linux_acceptance='HOLD')
    support.write_json(output/'observations.json',result);return result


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
            disk_before_sha256=sha(before),program_created_after_runtime_and_observer_freeze=True)
        save()
        machine=support.run_machine(output,case['board'],case['ram_mib'],args.qemu,built,
            fixture,module=module,timeout=300,frame_dumper=frame_dumper(fixture))
        report['machine']=machine;save()
        observations=observe(output,built,fixture,machine,module)
        after=Path(fixture['image']).read_bytes();assert after==before
        image=Path(program['path']).read_bytes()
        assert len(image)==program['bytes'] and sha(image)==program['sha256']
        for name in ('source','object','linked','syscall_plan','pathname_inputs'):
            assert support.identity(program[name]['path'])==program[name]
        if module is not None:assert support.identity(module)==report['module']
        report.update(status='PASS',observations=observations,disk_unchanged=True,
            disk_after_sha256=sha(after),backing_disk_bytes_compared=len(before),
            external_qmp_quit=True,guest_memory_or_register_mutation=False)
    except BaseException as error:
        report['error']=repr(error);raise
    finally:save()
    return report


def prepare(output,variants=('a','b')):
    """Assemble normal user programs and check pure models; execute no guest."""
    output=Path(output);output.mkdir(parents=True,exist_ok=False)
    report=dict(schema='heptakernel.disk-init-owned-stat-preparation.v1',status='FAIL',
        output=str(output),runtime_qualified=False,native_entries=0,
        privileged_host_executions=0,guest_executions=0,results=[],full_linux_acceptance='HOLD')
    def save():support.write_json(output/'report.json',report)
    try:
        paths=set(ordinary.source_paths())|{Path(__file__).resolve(),Path(oracle.__file__).resolve()}
        report['source_inputs']={str(path):support.identity(path) for path in sorted(paths)}
        report['tools']={name:support.identity(executable(name)) for name in ('as','ld','objdump')}
        report['tools']['python']=support.identity(Path(sys.executable).resolve())
        frozen=time.monotonic_ns();report['all_inputs_frozen_monotonic_ns']=frozen
        initial=pmm_observer.reference.reference([(0,64*1024*1024,1,1)],[],kernel_start=0x100000,kernel_end=0x300000)
        claimed=pmm_observer.claim_reference.reference(initial)
        report['synthetic_loader_input']=dict(ram_mib=64,kernel_start=0x100000,kernel_end=0x300000,
            from_guest_results=False,initial_physical_pages=claimed['physical_pages'])
        for variant in variants:
            case=output/variant;case.mkdir()
            program=oracle.user_program(case/'program',frozen,variant);files={}
            for name,size,stride in (('alpha',2399,37),('beta',3073,43)):
                path=case/(name+'.bin');payload=bytes((i*stride+17)&255 for i in range(size));path.write_bytes(payload)
                files['/vfs/'+name+'.bin']=dict(payload_path=str(path),size=size,sha256=sha(payload))
            fixture=dict(program=program,files=files);wanted=oracle.expected(fixture,initial,claimed)
            rows=wanted['rows'];memory=wanted['memory'];vm=wanted['vm']
            (case/'expected-initial-pages.bin').write_bytes(bytes(memory.initial[support.STACK])+bytes(memory.initial[support.CODE])+memory.data())
            for physical,data in sorted(vm.contents.items()):(case/f'expected-anonymous-{physical:08x}.bin').write_bytes(data)
            for key in ('context','state','private_request','planner_request','plan','path_request','path_plan'):(case/('expected-'+key.replace('_','-')+'.bin')).write_bytes(wanted[key])
            summaries=[dict(index=r['index'],label=r['label'],result=r['signed_result'],metadata_result=r['metadata_result'],
                planner_result=r['planner_result'],copied=r['copied'],segments=r['segments'],registers_hex=r['registers'].hex(),
                snapshot_hex=r['snapshot'].hex(),stat_record_hex=None if r['stat_record'] is None else r['stat_record'].hex(),
                vfs_state_preserved=r['state_before']==r['state_after']) for r in rows]
            support.write_json(case/'expected-calls.json',summaries)
            result=dict(variant=variant,status='PASS',program=program,fixture=fixture,calls=len(rows),
                metadata_calls=sum(r['metadata'] for r in rows),owned_stat_calls=sum(r['owned_stat'] for r in rows),
                copied_bytes=sum(r['copied'] for r in rows if r['copied'] is not None),
                complete_successful_stat_records=sum(r['metadata'] and r['result']==0 for r in rows),
                partial_transfers=sum(r['copied'] is not None and 0<r['copied']<oracle.STAT_BYTES for r in rows),
                zero_prefix_refusals=sum(r['copied']==0 for r in rows),
                errno_returns=sum(r['signed_result']<0 for r in rows),snapshot_bytes=sum(len(r['snapshot']) for r in rows),
                code_bytes=program['code_bytes'],initial_frames=6,ever_allocated_anonymous_frames=len(vm.contents))
            assert result['calls']==len(oracle.plan(variant))
            support.write_json(case/'report.json',result);report['results'].append(result);save()
        for row in (*report['source_inputs'].values(),*report['tools'].values()):assert support.identity(row['path'])==row
        report.update(status='PASS',all_sources_and_tools_reread=True,
            planned_boots=4,planned_syscall_returns=2*sum(row['calls'] for row in report['results']),
            planned_metadata_calls=2*sum(row['metadata_calls'] for row in report['results']),
            planned_owned_stat_calls=2*sum(row['owned_stat_calls'] for row in report['results']),
            planned_copied_bytes=2*sum(row['copied_bytes'] for row in report['results']),artifact_manifest=artifact_manifest(output))
    except BaseException as error:report['error']=repr(error);raise
    finally:save()
    print(json.dumps(dict(status=report['status'],guest_executions=0,runtime_qualified=False,
        planned_syscall_returns=report.get('planned_syscall_returns'),report=str(output/'report.json'))))
    return report



def observer_sources(observer_root):
    if observer_root is None:return {}
    assert observer_root!=ROOT, 'overlay is a separate observer source domain'
    paths=(Path(__file__).resolve(),Path(oracle.__file__).resolve(),
        observer_root/'tools/run_disk_init_owned_stat_observer.py')
    expected={'tests/test_disk_init_owned_stat_runtime.py','tests/disk_init_owned_stat_runtime_support.py',
        'tools/run_disk_init_owned_stat_observer.py'}
    result={str(path.relative_to(observer_root)):support.identity(path) for path in paths}
    assert set(result)==expected
    return result


def verify_observer_inputs(report):
    root=report.get('observer_source_root')
    if root is None:
        assert not report.get('observer_inputs')
        return
    root=Path(root)
    assert root!=ROOT and report['native_source_root']==str(ROOT)
    assert report['native_verifier']==support.identity(Path(support.runtime.__file__).resolve())
    expected=observer_sources(root)
    assert expected==report['observer_inputs']
    for name,row in expected.items():
        assert support.identity(row['path'])==row
        assert sha((Path(report['output'])/'observer-inputs'/name).read_bytes())==row['sha256']


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('runtime-report','qemu','qemu-binary'):
        parser.add_argument('--'+name,type=Path)
    parser.add_argument('--output',type=Path,required=True)
    parser.add_argument('--observer-source-root',type=Path,help='Explicit observer overlay; retained native verifier stays in its original source domain')
    parser.add_argument('--smoke',action='store_true',help='Development-only PC first workload')
    parser.add_argument('--prepare-only',action='store_true',help='Assemble and run pure independent models; no native or guest execution')
    parser.add_argument('--owned-paths',action='store_true',help='Qualify the two owned pathname input workloads instead of output-only regression workloads')
    args=parser.parse_args()
    variants=('c','d') if args.owned_paths else ('a','b')
    for name,value in vars(args).items():
        if isinstance(value,Path):setattr(args,name,value.resolve())
    observer_root=getattr(args,'observer_source_root',None)
    if args.prepare_only:
        if observer_root is not None:parser.error('--prepare-only does not select an observer overlay')
        if args.smoke or any(getattr(args,name) is not None for name in ('runtime_report','qemu','qemu_binary')):
            parser.error('--prepare-only takes only --output')
        prepare(args.output,variants);return
    if any(getattr(args,name) is None for name in ('runtime_report','qemu','qemu_binary')):
        parser.error('runtime execution requires --runtime-report, --qemu and --qemu-binary')
    overlay_sources=observer_sources(observer_root)
    for path in (Path(__file__).resolve(),Path(oracle.__file__).resolve()):
        if not path.is_relative_to(ROOT) and observer_root is None:
            parser.error('runtime qualification requires candidate tests installed into the repository source set or an explicit observer overlay')
    built=support.runtime.verify_runtime(args.runtime_report)
    assert built['status']=='BUILT' and built['runtime_qualified'] is False
    assert built['native']['linked_object_count']==101
    assert built['native']['preserved_vm_runtime_native']['linked_object_count']==64
    records=built['native']['usercopy_frame']['native']['contract']['records']
    for name,parameters,result in (('native_vfs_open_packet',[6,6,7],3),('native_vfs_newfstatat',[6,7,6],1)):
        imported=[row for row in records if row['kind']==1 and row['name']==name]
        assert len(imported)==1, 'caller lacks a unique owned metadata import'
        assert (imported[0]['parameters'],imported[0]['result'],imported[0]['effects'],imported[0]['register_words'])==(parameters,result,14,6)
    for name in ('native_disk_init_usercopy_frame','native_disk_init_usercopy','native_vfs_open_packet','native_vfs_newfstatat'):
        assert name in built['physical_binding']['symbols']
    output=args.output;output.mkdir(parents=True,exist_ok=False)
    report=dict(schema='heptakernel.disk-init-owned-stat-runtime-qualification.v1',status='FAIL',
        output=str(output),runtime_report=support.identity(args.runtime_report),
        native_source_root=str(ROOT),observer_source_root=None if observer_root is None else str(observer_root),
        observer_inputs=overlay_sources,native_verifier=support.identity(Path(support.runtime.__file__).resolve()),
        runtime_image=built['executable']['image'],runtime_qualified=False,
        bounded_owned_stat_qualified=False,development_filtered=args.smoke,
        bounded_owned_pathname_qualified=False,owned_pathname_workloads=args.owned_paths,
        one_runtime_image_for_all_cases=True,source_inputs={},tools={},results=[],
        user_program_is_normal_disk_input=True,live_guest_memory_modified=False,
        external_readonly_qmp_observation=True,privileged_host_executions=0,
        runtime_test_oracle=False,runtime_syscall_quota=False,
        full_linux_acceptance='HOLD',general_usercopy_or_linux_compatibility_qualified=False,
        path_metadata_output_usercopy_qualified=False,path_input_owned_usercopy_qualified=False,
        supervisor_fault_recovery_qualified=False,
        scheduler_or_smp_qualified=False,initial_six_frame_release_qualified=False)
    def save():support.write_json(output/'report.json',report)
    try:
        sources={str(path.relative_to(ROOT)):support.identity(path) for path in ordinary.source_paths()}
        for path in (Path(__file__).resolve(),Path(oracle.__file__).resolve()):
            if path.is_relative_to(ROOT):assert str(path.relative_to(ROOT)) in sources
            else:assert str(path.relative_to(observer_root)) in overlay_sources
        for name,row in sources.items():
            target=output/'inputs'/name;target.parent.mkdir(parents=True,exist_ok=True)
            raw=(ROOT/name).read_bytes();assert sha(raw)==row['sha256'];target.write_bytes(raw)
        for name,row in overlay_sources.items():
            target=output/'observer-inputs'/name;target.parent.mkdir(parents=True,exist_ok=True)
            raw=Path(row['path']).read_bytes();assert sha(raw)==row['sha256'];target.write_bytes(raw)
        tools={name:support.identity(executable(name)) for name in ('as','ld','objdump')}
        tools.update(python=support.identity(Path(sys.executable).resolve()),
            qemu=support.identity(args.qemu),qemu_binary=support.identity(args.qemu_binary))
        for name in ('mke2fs','debugfs','e2fsck'):
            tools[name]=support.identity(fixture_tools.executable(name))
        assert tools['qemu_binary']['sha256']==QEMU_SHA256
        commands=[];version=command(output,'qemu-version',[args.qemu,'--version'],commands).decode()
        assert '10.0.13' in version
        frozen=time.monotonic_ns();assert frozen>built['image_frozen_monotonic_ns']
        report.update(source_inputs=sources,tools=tools,commands=commands,
            all_inputs_frozen_monotonic_ns=frozen,program_generation_after_input_freeze=True)
        support.write_json(output/'runtime-build-reference.json',dict(
            report=report['runtime_report'],image=report['runtime_image'],
            manifest=built['artifact_manifest'],external_native_artifacts_must_accompany_capsule=True))
        save()
        cases=[dict(name=board+'-'+variant,board=board,variant=variant,kind='positive',
            ram_mib=64 if variant in ('a','c') else 32,block_size=1024 if variant in ('a','c') else 4096,
            module_bytes=0 if variant in ('a','c') else 1024)
            for board in ('pc','q35') for variant in variants]
        if args.smoke:cases=cases[:1]
        for case in cases:
            report['results'].append(run_case(output/case['name'],case,args,built,frozen));save()
        ordinary.verify_inputs(report);verify_observer_inputs(report)
        observations=[row['observations'] for row in report['results']]
        assert len({row['runtime_image']['sha256'] for row in report['results']})==1
        if not args.smoke:
            assert {(row['case']['board'],row['case']['variant']) for row in report['results']}=={
                (board,variant) for board in ('pc','q35') for variant in variants}
        totals={name:sum(row[name] for row in observations) for name in (
            'actual_syscalls','completed_returns','metadata_calls','owned_stat_calls','legacy_metadata_calls','successful_metadata_calls',
            'stat_calls','lstat_calls','newfstatat_calls',
            'owned_pathname_calls','pathname_copied_bytes','pathname_two_segment_transfers','pathname_noncontiguous_transfers',
            'pathname_short_captures','owned_pathname_successes','owned_pathname_legacy_outputs',
            'native_copied_bytes','actual_positive_transfers','partial_metadata_transfers','zero_prefix_refusals',
            'metadata_refusals','planner_refusals','two_segment_transfers','noncontiguous_two_segment_transfers',
            'errno_returns','complete_stat_record_bytes_compared','complete_return_register_bytes_compared','exact_intermediate_snapshot_bytes',
            'complete_initial_user_frame_bytes_compared','complete_anonymous_physical_bytes_compared',
            'complete_vfs_context_bytes_compared','complete_private_request_bytes_compared',
            'complete_plan_bytes_compared','whole_vm_publication_bytes_compared')}
        if not args.smoke:
            assert len(observations)==4
            assert totals['actual_syscalls']==totals['completed_returns']==2*sum(len(oracle.plan(v)) for v in variants)
            assert all(totals[name]>0 for name in ('stat_calls','lstat_calls','newfstatat_calls',
                'partial_metadata_transfers','zero_prefix_refusals','metadata_refusals','planner_refusals',
                'noncontiguous_two_segment_transfers'))
            if args.owned_paths:
                assert all(totals[name]>0 for name in ('owned_pathname_calls','pathname_copied_bytes','pathname_two_segment_transfers',
                    'pathname_noncontiguous_transfers','pathname_short_captures','owned_pathname_successes','owned_pathname_legacy_outputs'))
        report.update(status='PASS',runtime_qualified=not args.smoke,
            bounded_owned_pathname_qualified=args.owned_paths and not args.smoke,
            path_input_owned_usercopy_qualified=args.owned_paths and not args.smoke,
            bounded_owned_stat_qualified=not args.smoke,path_metadata_output_usercopy_qualified=not args.smoke,
            boots=len(observations),
            **totals,all_anonymous_pages_released=True,initial_six_frames_retained=True,
            all_transferred_physical_pages_observed_in_full=True,
            all_sources_tools_runtime_and_disk_inputs_reread=True,
            artifact_manifest=artifact_manifest(output))
        ordinary.verify_inputs(report);verify_observer_inputs(report)
    except BaseException as error:
        report['error']=repr(error);raise
    finally:save()
    print(json.dumps(dict(status=report['status'],boots=report.get('boots'),
        actual_syscalls=report.get('actual_syscalls'),metadata_calls=report.get('metadata_calls'),native_copied_bytes=report.get('native_copied_bytes'),
        qualified=report['bounded_owned_stat_qualified'],report=str(output/'report.json'))))


if __name__=='__main__':main()
