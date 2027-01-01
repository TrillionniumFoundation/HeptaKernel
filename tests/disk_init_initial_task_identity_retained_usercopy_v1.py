#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Explicit legacy-capture observer for initial-task identity runtime109."""
from __future__ import annotations
from test_disk_init_usercopy_runtime import *
import disk_init_initial_task_identity_retained_usercopy_model_v1 as identity_model


def predictions(machine,symbols,fixture):
    _,get=memory_reader(machine,symbols)
    low=Path(machine['dumps']['low-memory']['file']['path']).read_bytes()
    extra=Path(machine['dumps']['extra-metadata']['file']['path']).read_bytes()
    loader=pmm_observer.parse_handoff(low,extra,get('boot_request',32),get('boot_work',16384),True)
    initial,claimed=pmm_observer.expected_user_memory(loader,symbols)
    return loader,initial,claimed,identity_model.expected(fixture,initial,claimed)


def frame_dumper(fixture):
    def dump(monitor,machine,symbols,output):
        loader,initial,claimed,expected=predictions(machine,symbols,fixture)
        # Capture before asserting final allocator state, preserving failure evidence.
        for name,physical in zip(support.USER_FRAME_NAMES,claimed['physical_pages'],strict=True):
            label='allocated-user-'+name
            machine['dumps'][label]=monitor.dump(physical,4096,Path(output)/(label+'.bin'))
        machine['user_memory_dump_prediction']=dict(physical_pages=claimed['physical_pages'],bytes=24576,
            from_actual_loader_records_and_independent_allocator=True,from_native_claim_receipt=False)
        pages=sorted(expected['vm'].contents)
        for physical in pages:
            label=f'usercopy-anonymous-{physical:08x}'
            machine['dumps'][label]=monitor.dump(physical,4096,Path(output)/(label+'.bin'))
        machine['usercopy_page_prediction']=dict(initial_frames=claimed['physical_pages'],anonymous_frames=pages,
            actual_loader_rows=loader['rows'],actual_loader_modules=loader['modules'],original_metadata_sha256=sha(initial['metadata']),
            from_requests_and_independent_allocator=True,from_native_reply_or_page_tables=False,includes_freed_pages_with_retained_contents=True)
    return dump


def observe(output,built,fixture,machine,module=None):
    output=Path(output);symbols=built['physical_binding']['symbols'];at,get=memory_reader(machine,symbols)
    for row in machine['dumps'].values():
        raw=Path(row['file']['path']).read_bytes();assert len(raw)==row['bytes'] and sha(raw)==row['file']['sha256']
    loader,initial,claimed,expected=predictions(machine,symbols,fixture)
    memory,vm,rows=expected['memory'],expected['vm'],expected['rows'];last=rows[-1];legacy=expected['legacy_capture']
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
        row=machine['dumps'][f'usercopy-anonymous-{physical:08x}'];assert row['address']==physical and row['bytes']==4096
        actual=Path(row['file']['path']).read_bytes();compare(actual,wanted,f'whole independently predicted anonymous page {physical:#x}')
        anonymous_records.append(dict(physical=physical,bytes=4096,sha256=sha(actual),final_owner_released=True,complete_contents_compared=True))
    compare(get('frame_bridge_context',13712),expected['context'],'complete original VFS frame context and staging')
    compare(get('state',9024),expected['state'],'complete canonical descriptor/OFD/inode state')
    compare(get('user_first',4096),bytes(memory.legacy[:4096]),'complete legacy copy window')
    compare(get('user_second',4096),bytes(4096),'legacy neighbour untouched')
    context=get('system_context',81920)
    compare(context[oracle.PRIVATE_REQUEST:oracle.PRIVATE_REQUEST+136],expected['private_request'],'immutable private request and copied-prefix result')
    compare(context[oracle.PLANNER_REQUEST:oracle.PLANNER_REQUEST+64],expected['planner_request'],'last complete ordinary planner request')
    compare(context[oracle.PLAN:oracle.PLAN+192],expected['plan'],'last complete owner-derived copy plan')
    compare(context[oracle.PLAN+192:],bytes(81920-oracle.PLAN-192),'unused composite-context tail retained')
    compare(get('saved',128),legacy['saved'],'full original saved syscall registers')
    compare(get('adapter_request',16),words(1,legacy['result']),'full-width return request')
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
    summaries=[dict(index=r['index'],label=r['label'],number=r['number'],result=r['signed_result'],admitted=r['admitted'],copied=r['copied'],
        segments=r['segments'],registers_hex=r['registers'].hex(),snapshot_hex=r['snapshot'].hex(),copy_window_hash=r['copy_hash'],
        state_before_sha256=sha(r['state_before']),state_after_sha256=sha(r['state_after'])) for r in rows]
    support.write_json(output/'expected-calls.json',summaries)
    support.write_json(output/'expected-memory.json',dict(actual_loader_rows=loader['rows'],actual_loader_modules=loader['modules'],
        initial_physical_frames=claimed['physical_pages'],anonymous_frames=anonymous_records,transactions=vm.history,
        final_state=expected['anonymous']['state'],final_book=expected['anonymous']['book'],final_tables=expected['anonymous']['tables']))
    copied_rows=[r for r in rows if r['copied'] is not None and r['copied']>0]
    result=dict(status='PASS',actual_syscalls=len(rows),completed_returns=len(rows),
        read_write_syscalls=sum(r['number'] in (0,1) for r in rows),native_copied_bytes=sum(r['copied'] for r in copied_rows),
        actual_positive_transfers=len(copied_rows),short_positive_transfers=sum(r['copied']<r['admitted'] for r in copied_rows),
        zero_prefix_refusals=sum(r['copied']==0 for r in rows),two_segment_transfers=sum(len(r['segments'])==2 and bool(r['copied']) for r in rows),
        noncontiguous_two_segment_transfers=sum(len(r['segments'])==2 and r['segments'][1][1]!=r['segments'][0][1]+4096 for r in rows),
        full_page_transfers=sum(r['copied']==4096 for r in rows),errno_returns=sum(r['signed_result']<0 for r in rows),
        errno_counts=dict(collections.Counter(str(r['signed_result']) for r in rows if r['signed_result']<0)),
        complete_return_register_bytes_compared=160*len(rows),exact_intermediate_snapshot_bytes=sum(len(r['snapshot']) for r in rows),
        complete_initial_user_frame_bytes_compared=24576,complete_anonymous_physical_bytes_compared=4096*len(vm.contents),
        complete_vfs_context_bytes_compared=13712,complete_private_request_bytes_compared=136,complete_plan_bytes_compared=192,
        whole_vm_publication_bytes_compared=128+544+8192+4096,immutable_runtime_bytes_compared=immutable,whole_disk_snapshot_bytes_compared=len(disk),
        original_integer_registers_preserved=True,legacy_copy_window_retained=True,expected_physical_addresses_from_loader_and_requests=True,
        native_allocation_results_or_pte_bytes_used_as_expected=False,all_anonymous_pages_released=True,initial_six_frames_retained=True,
        all_transferred_physical_pages_observed_in_full=True,actual_supervisor_page_faults=0,permission_failures_checked_before_data_access=True,
        fault_recovery_qualified=False,positional_usercopy_qualified=False,general_usercopy_or_linux_compatibility_qualified=False,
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
        for name in ('source','object','linked','syscall_plan'):
            assert support.identity(program[name]['path'])==program[name]
        if module is not None:assert support.identity(module)==report['module']
        report.update(status='PASS',observations=observations,disk_unchanged=True,
            disk_after_sha256=sha(after),backing_disk_bytes_compared=len(before),
            external_qmp_quit=True,guest_memory_or_register_mutation=False)
    except BaseException as error:
        report['error']=repr(error);raise
    finally:save()
    return report


def source_binding():
    import author_disk_init_initial_task_identity_retained_v1 as author
    return author.adapter_binding('usercopy')
