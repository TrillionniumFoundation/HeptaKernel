#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Observe TLS GET copyout through six independently authored user-mode boots.
QMP only reads, stops and quits. Expected owners and bytes derive independently.
"""
from __future__ import annotations
import argparse,collections,json,re,secrets,struct,sys,time
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit('TLS GET runtime qualification requires assertions')
import disk_init_runtime_support as support
import disk_init_pmm_observer as pmm_observer
import disk_init_tls_get_runtime_support as oracle
from test_disk_init_tls_set_runtime import cpu_tls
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


def predictions(machine,symbols,fixture):
    _,get=memory_reader(machine,symbols)
    low=Path(machine['dumps']['low-memory']['file']['path']).read_bytes()
    extra=Path(machine['dumps']['extra-metadata']['file']['path']).read_bytes()
    loader=pmm_observer.parse_handoff(low,extra,get('boot_request',32),get('boot_work',16384),True)
    initial,claimed=pmm_observer.expected_user_memory(loader,symbols)
    return loader,initial,claimed,oracle.expected(fixture,initial,claimed,symbols['gs_descriptor'])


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
            label=f'tls-get-anonymous-{physical:08x}'
            machine['dumps'][label]=monitor.dump(physical,4096,Path(output)/(label+'.bin'))
        machine['tls_get_page_prediction']=dict(initial_frames=claimed['physical_pages'],anonymous_frames=pages,
            actual_loader_rows=loader['rows'],actual_loader_modules=loader['modules'],original_metadata_sha256=sha(initial['metadata']),
            from_requests_and_independent_allocator=True,from_native_reply_or_page_tables=False,includes_freed_pages_with_retained_contents=True)
    return dump


def observe_storage(machine,fixture):
    compare=support.compare;disk=support.disk
    DMA,CTX,IMAGE,IMAGE_BYTES=support.DMA,support.CTX,support.IMAGE,support.IMAGE_BYTES
    disk_image=Path(fixture['image']).read_bytes()
    assert len(disk_image)==IMAGE_BYTES and sha(disk_image)==fixture['image_sha256']
    def external(name,address,size):
        row=machine['dumps'][name];data=Path(row['file']['path']).read_bytes()
        assert len(data)==row['bytes'] and sha(data)==row['file']['sha256']
        offset=address-row['address'];assert 0<=offset and offset+size<=len(data)
        return data[offset:offset+size]
    device=None
    if True:
        block=disk.block
        device=dict(zip(block.CONTEXT_FIELDS,struct.unpack('<32Q',external('context-reservation',CTX,256))))
        controlled=dict(magic=int.from_bytes(b'VBLK0003','little'),phase=1,pci_target=0x80002000,guest_features=32 if machine['readonly_media'] else 0,
            queue_size=1024,queue_pfn=DMA>>12,capacity_sectors=8192,avail_idx=8192,last_used_idx=8192,
            request_sector=8191,request_op=1,submissions=8192,completions=8192,last_used_head=0,last_used_len=513,
            last_status_byte=0,last_result=1,device_status=7,pci_identity=0x10011af4,failure_code=0)
        assert {n:device[n] for n in controlled}==controlled and device['polls']>=8192 and device['last_isr'] in (0,1)
        assert bool(device['host_features']&32)==machine['readonly_media']
        block.dma_expected(external('dma-reservation',DMA,0x9000),dict(ordinal=8192,operation=1,sector=8191,payload=disk_image[-512:]),[513]*1024, dma_base=DMA)
        compare(external('snapshot-reservation',IMAGE,IMAGE_BYTES),disk_image,'entire immutable device snapshot')
        for name,address,size in (('dma-reservation',0x5df000,4096),('dma-reservation',0x5e9000,4096),
            ('context-reservation',0x5ef000,4096),('context-reservation',CTX+256,4096-256),
            ('snapshot-reservation',0x7ff000,4096),('snapshot-reservation',0xc00000,4096)):
            compare(external(name,address,size),bytes(size),'untouched reservation padding: '+hex(address))
    return device


def observe(output,built,fixture,machine,module=None):
    output=Path(output);symbols=built['physical_binding']['symbols'];at,get=memory_reader(machine,symbols)
    for row in machine['dumps'].values():
        raw=Path(row['file']['path']).read_bytes();assert len(raw)==row['bytes'] and sha(raw)==row['file']['sha256']
    loader,initial,claimed,expected=predictions(machine,symbols,fixture)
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
        row=machine['dumps'][f'tls-get-anonymous-{physical:08x}'];assert row['address']==physical and row['bytes']==4096
        actual=Path(row['file']['path']).read_bytes();compare(actual,wanted,f'whole independently predicted anonymous page {physical:#x}')
        anonymous_records.append(dict(physical=physical,bytes=4096,sha256=sha(actual),final_owner_released=True,complete_contents_compared=True))
    compare(get('frame_bridge_context',13712),expected['context'],'complete original VFS frame context and staging')
    compare(get('state',9024),expected['state'],'complete canonical descriptor/OFD/inode state')
    compare(get('user_first',4096),bytes(memory.legacy[:4096]),'complete legacy copy window')
    compare(get('user_second',4096),bytes(memory.legacy[4096:]),'complete second legacy user page')
    compare(get('tls_context',1024),expected['tls_root'],'complete independent TLS owner, plans and last SET evidence')
    sampled=cpu_tls((output/'cpu-registers.txt').read_text())
    assert sampled==dict(fs=dict(base=expected['hardware'][0],selector=expected['hardware'][2]),
                         gs=dict(base=expected['hardware'][1],selector=expected['hardware'][3]))
    assert machine['cpu']['fs']==expected['hardware'][2]
    context=get('system_context',81920)
    compare(context[oracle.PRIVATE_REQUEST:oracle.PRIVATE_REQUEST+136],expected['private_request'],'immutable private request and copied-prefix result')
    compare(context[oracle.PLANNER_REQUEST:oracle.PLANNER_REQUEST+64],expected['planner_request'],'last complete ordinary planner request')
    compare(context[oracle.PLAN:oracle.PLAN+192],expected['plan'],'last complete owner-derived copy plan')
    compare(context[oracle.PLAN+192:],bytes(81920-oracle.PLAN-192),'unused composite-context tail retained')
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
    storage=observe_storage(machine,fixture)
    disk=Path(fixture['image']).read_bytes();snapshot_row=machine['dumps']['snapshot-reservation']
    snapshot=Path(snapshot_row['file']['path']).read_bytes();disk_at=support.IMAGE-snapshot_row['address']
    compare(snapshot[disk_at:disk_at+len(disk)],disk,'complete unchanged disk snapshot')
    if module is not None:
        assert len(loader['modules'])==1
        compare(Path(machine['dumps']['module-0']['file']['path']).read_bytes(),Path(module).read_bytes(),'complete loader module retained')
    else:assert not loader['modules']
    cpu=machine['cpu'];assert machine['stopped_reason']=='user-owned-pause-loop'
    assert (cpu['cpl'],cpu['cs'],cpu['ss'],cpu['gs'],cpu['rsp'],cpu['hlt'],cpu['efer'])==(3,0x43,0x3b,expected['hardware'][3],support.USER_RSP,0,0xd01)
    assert cpu['cr3']==symbols['pml4'] and cpu['cr2']==0 and not cpu['smm']
    assert cpu['cr0']&0x80010001==0x80010001 and cpu['cr4']&0x20 and not cpu['cr4']&0x211000
    assert cpu['rfl']&0x200 and not cpu['rfl']&0x400
    assert program['symbols']['user_pause']<=cpu['rip']<program['symbols']['user_pause_end']
    assert cpu['rax']==program['token'] and (output/'debug.log').read_bytes()==b''
    hardware=(output/'hardware.log').read_text()
    assert not re.findall(r'^\s*\d+: v=0e e=[0-9a-f]+ i=\d+ cpl=\d+ ',hardware,re.I|re.M),'bounded copies must not enter a page-fault handler'
    summaries=[dict(index=r['index'],label=r['label'],number=r['number'],option=r['option'],result=r['signed_result'],mode=r['mode'],copied=r['copied'],
        segments=r['segments'],registers_hex=r['registers'].hex(),snapshot_hex=r['snapshot'].hex(),copy_window_hash=r['copy_hash'],
        get_value=r['get_value'],before_tls=r['before_tls'],after_tls=r['after_tls'],
        tls_generation=r['tls_generation'],tls_root_hex=r['tls_root'].hex(),tls_observation_hex=r['tls_observation'].hex(),
        state_before_sha256=sha(r['state_before']),state_after_sha256=sha(r['state_after'])) for r in rows]
    support.write_json(output/'expected-calls.json',summaries)
    support.write_json(output/'expected-memory.json',dict(actual_loader_rows=loader['rows'],actual_loader_modules=loader['modules'],
        initial_physical_frames=claimed['physical_pages'],anonymous_frames=anonymous_records,transactions=vm.history,
        final_state=expected['anonymous']['state'],final_book=expected['anonymous']['book'],final_tables=expected['anonymous']['tables']))
    get_rows=[r for r in rows if r['is_get']]
    copied_rows=[r for r in get_rows if r['result']==0]
    result=dict(status='PASS',actual_syscalls=len(rows),completed_returns=len(rows),
        get_syscalls=len(get_rows),successful_gets=len(copied_rows),refused_gets=len(get_rows)-len(copied_rows),
        successful_sets=sum(r['is_set'] and r['result']==0 for r in rows),native_copied_bytes=8*len(copied_rows),
        actual_positive_transfers=len(copied_rows),short_positive_transfers=0,
        partial_prefix_refusals=sum(r['mode']=='owned' and 0<r['copied']<8 and r['signed_result']==-14 for r in get_rows),
        zero_prefix_refusals=sum(r['copied']==0 for r in get_rows),
        two_segment_transfers=sum(len(r['segments'])==2 for r in copied_rows),
        noncontiguous_two_segment_transfers=sum(len(r['segments'])==2 and r['segments'][1][1]!=r['segments'][0][1]+4096 for r in copied_rows),
        legacy_get_syscalls=sum(r['mode']=='legacy' for r in get_rows),
        owned_get_syscalls=sum(r['mode']=='owned' for r in get_rows),
        actual_segment_reads=expected['segment_reads'],errno_returns=sum(r['signed_result']<0 for r in rows),
        errno_counts=dict(collections.Counter(str(r['signed_result']) for r in rows if r['signed_result']<0)),
        complete_return_register_bytes_compared=160*len(rows),exact_intermediate_snapshot_bytes=sum(len(r['snapshot']) for r in rows),
        complete_initial_user_frame_bytes_compared=24576,complete_anonymous_physical_bytes_compared=4096*len(vm.contents),
        complete_vfs_context_bytes_compared=13712,complete_private_request_bytes_compared=136,complete_plan_bytes_compared=192,
        complete_tls_root_bytes_compared=1024,complete_tls_observation_bytes_compared=len(rows)*32,
        final_cpu_tls=sampled,tls_generation=expected['tls_generation'],
        get_preserves_owner_generation_and_last_set_evidence=True,complete_destination_admission_before_write=True,
        error_destinations_and_surrounding_memory_compared=True,full_u64_bases_and_addresses_compared=True,
        single_consumed_authority_per_callback=True,
        whole_vm_publication_bytes_compared=128+544+8192+4096,immutable_runtime_bytes_compared=immutable,whole_disk_snapshot_bytes_compared=len(disk),
        original_integer_registers_preserved=True,legacy_copy_window_retained=True,expected_physical_addresses_from_loader_and_requests=True,
        native_allocation_results_or_pte_bytes_used_as_expected=False,all_anonymous_pages_released=True,initial_six_frames_retained=True,
        all_transferred_physical_pages_observed_in_full=True,actual_supervisor_page_faults=0,permission_failures_checked_before_data_access=True,
        fault_recovery_qualified=False,complete_linux_arch_prctl_qualified=False,general_usercopy_or_linux_compatibility_qualified=False,
        device_context=storage,whole_device_context_bytes_compared=256,whole_dma_bytes_compared=0x9000,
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
            fixture,module=module,readonly=case['readonly'],timeout=300,frame_dumper=frame_dumper(fixture))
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


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('runtime-report','qemu','qemu-binary','output'):
        parser.add_argument('--'+name,type=Path,required=True)
    parser.add_argument('--smoke',action='store_true',help='Development-only PC first workload')
    args=parser.parse_args()
    for name,value in vars(args).items():
        if isinstance(value,Path):setattr(args,name,value.resolve())
    built=support.runtime.verify_runtime(args.runtime_report)
    assert built['status']=='BUILT' and built['runtime_qualified'] is False
    assert built['native']['linked_object_count']==support.runtime.profile(built).NATIVE_OBJECT_COUNT
    assert built['tls_get_syscall_owned_by_hia'] is True and built['tls_get_options']==[4099,4100]
    assert built['tls_get_copyout_bytes']==8 and built['tls_get_complete_range_admission_before_write'] is True
    assert built['native']['preserved_vm_runtime_native']['linked_object_count']==64
    for name in ('native_disk_init_tls_get_copyout','native_disk_init_tls_frame','native_disk_init_usercopy'):
        assert name in built['physical_binding']['symbols']
    output=args.output;output.mkdir(parents=True,exist_ok=False)
    report=dict(schema='heptakernel.disk-init-tls-get-runtime.v1',status='FAIL',
        output=str(output),runtime_report=support.identity(args.runtime_report),
        runtime_image=built['executable']['image'],runtime_qualified=False,
        bounded_tls_get_copyout_qualified=False,development_filtered=args.smoke,
        one_runtime_image_for_all_cases=True,source_inputs={},tools={},results=[],
        user_program_is_normal_disk_input=True,live_guest_memory_modified=False,
        external_readonly_qmp_observation=True,privileged_host_executions=0,
        runtime_test_oracle=False,runtime_syscall_quota=False,
        full_linux_acceptance='HOLD',general_usercopy_or_linux_compatibility_qualified=False,
        complete_linux_arch_prctl_qualified=False,supervisor_fault_recovery_qualified=False,
        scheduler_or_smp_qualified=False,initial_six_frame_release_qualified=False)
    def save():support.write_json(output/'report.json',report)
    try:
        sources={str(path.relative_to(ROOT)):support.identity(path) for path in ordinary.source_paths()}
        for path in (Path(__file__).resolve(),Path(oracle.__file__).resolve()):
            assert str(path.relative_to(ROOT)) in sources
        for name,row in sources.items():
            target=output/'inputs'/name;target.parent.mkdir(parents=True,exist_ok=True)
            raw=(ROOT/name).read_bytes();assert sha(raw)==row['sha256'];target.write_bytes(raw)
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
        cases=[dict(name=board+'-'+variant+('-readonly' if readonly else ''),board=board,variant=variant,kind='positive',
            ram_mib=64 if variant=='a' else 32,block_size=1024 if variant=='a' else 4096,
            module_bytes=0 if variant=='a' else 1024,readonly=readonly)
            for board in ('pc','q35') for variant,readonly in (('a',False),('b',False),('b',True))]
        if args.smoke:cases=cases[:1]
        for case in cases:
            report['results'].append(run_case(output/case['name'],case,args,built,frozen));save()
        ordinary.verify_inputs(report)
        observations=[row['observations'] for row in report['results']]
        assert len({row['runtime_image']['sha256'] for row in report['results']})==1
        if not args.smoke:
            assert {(row['case']['board'],row['case']['variant'],row['case']['readonly']) for row in report['results']}=={
                (board,variant,readonly) for board in ('pc','q35') for variant,readonly in (('a',False),('b',False),('b',True))}
        totals={name:sum(row[name] for row in observations) for name in (
            'actual_syscalls','completed_returns','get_syscalls','successful_gets','refused_gets','successful_sets','native_copied_bytes',
            'actual_positive_transfers','short_positive_transfers','zero_prefix_refusals',
            'two_segment_transfers','noncontiguous_two_segment_transfers','partial_prefix_refusals',
            'owned_get_syscalls','legacy_get_syscalls','actual_segment_reads',
            'errno_returns','complete_return_register_bytes_compared','exact_intermediate_snapshot_bytes',
            'complete_initial_user_frame_bytes_compared','complete_anonymous_physical_bytes_compared',
            'complete_vfs_context_bytes_compared','complete_private_request_bytes_compared',
            'complete_plan_bytes_compared','whole_vm_publication_bytes_compared',
            'complete_tls_root_bytes_compared','complete_tls_observation_bytes_compared')}
        if not args.smoke:
            assert len(observations)==6 and totals['actual_syscalls']==totals['completed_returns']==210
            assert totals['get_syscalls']==108 and totals['successful_gets']==56 and totals['refused_gets']==52
            assert totals['successful_sets']==30 and totals['native_copied_bytes']==448
            assert totals['partial_prefix_refusals']==14 and totals['short_positive_transfers']==0
            assert totals['legacy_get_syscalls']==10 and totals['owned_get_syscalls']==98
            assert totals['actual_segment_reads']==80
            assert totals['noncontiguous_two_segment_transfers']>=4 and totals['two_segment_transfers']==14
            assert totals['complete_tls_root_bytes_compared']==6144 and totals['complete_tls_observation_bytes_compared']==6720
        report.update(status='PASS',runtime_qualified=not args.smoke,
            bounded_tls_get_copyout_qualified=not args.smoke,boots=len(observations),
            **totals,all_anonymous_pages_released=True,initial_six_frames_retained=True,
            all_transferred_physical_pages_observed_in_full=True,
            all_sources_tools_runtime_and_disk_inputs_reread=True,
            artifact_manifest=artifact_manifest(output))
        ordinary.verify_inputs(report)
    except BaseException as error:
        report['error']=repr(error);raise
    finally:save()
    print(json.dumps(dict(status=report['status'],boots=report.get('boots'),
        actual_syscalls=report.get('actual_syscalls'),native_copied_bytes=report.get('native_copied_bytes'),
        qualified=report['bounded_tls_get_copyout_qualified'],report=str(output/'report.json'))))


if __name__=='__main__':main()

