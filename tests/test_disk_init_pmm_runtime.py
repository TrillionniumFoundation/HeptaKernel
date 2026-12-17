#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Observe default PMM initialization and six user frames under real loader data.

Normal QEMU boots only: QMP reads memory and controls stop/resume/quit. No
guest memory is modified, no live state is injected, and no test quota enters
the runtime. The independent loader and interval models compare every root.
"""
from __future__ import annotations
import argparse,copy,json,re,secrets,socket,struct,subprocess,sys,time
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('Native PMM qualification requires Python assertions')
import disk_init_runtime_support as support
import disk_init_pmm_observer as pmm
import test_disk_init_runtime as ordinary
import test_disk_init_timer as timer
import ext2_fixture_support as fixture_tools
from test_x86_syscall_capture import hardware_events
from test_x86_virtio_blk_legacy import QEMU_SHA256,artifact_manifest,command,executable
ROOT,sha=support.ROOT,support.sha


def snapshot_machine(output,monitor,built,case,cpu,text,argv,reason):
    output.mkdir();symbols=built['physical_binding']['symbols']
    cpu_path=output/'cpu-registers.txt';cpu_path.write_bytes(text.encode('utf-8'))
    pic_path=output/'pic-registers.txt';pic_path.write_bytes(monitor.human('info pic').encode('utf-8'))
    record=dict(command=argv,readonly_media=False,stopped_reason=reason,cpu=cpu,
        cpu_registers_snapshot=support.identity(cpu_path),pic_registers_snapshot=support.identity(pic_path),
        stopped_monotonic_ns=time.monotonic_ns(),dumps={})
    ranges=[('low-memory',0,1048576),
        ('kernel-memory',symbols['__kernel_start'],symbols['__kernel_end']-symbols['__kernel_start']),
        ('extra-metadata',symbols['__kernel_end'],0x5df000-symbols['__kernel_end']),
        ('dma-reservation',0x5df000,0xb000),('context-reservation',0x5ef000,0x2000)]
    ranges.append(('snapshot-reservation',0x7ff000,0x402000) if case['ram_mib']*1048576>=pmm.LOW
                  else ('snapshot-left-page',0x7ff000,4096))
    for name,address,size in ranges:
        record['dumps'][name]=monitor.dump(address,size,output/(name+'.bin'))
    support.dump_allocated_user_memory(monitor,record,symbols,output)
    low=Path(record['dumps']['low-memory']['file']['path']).read_bytes()
    extra=Path(record['dumps']['extra-metadata']['file']['path']).read_bytes()
    _,_,get=timer.kernel_memory(record,symbols)
    loader=pmm.parse_handoff(low,extra,get('boot_request',32),get('boot_work',16384),case['kind']=='positive')
    for index,(first,last) in enumerate(loader['modules']):
        record['dumps']['module-'+str(index)]=monitor.dump(first,last-first,output/('module-'+str(index)+'.bin'))
    record['ticks']=monitor.physical(symbols['irq_state']+8)[0]
    support.write_json(output/'machine.json',record);return record


def run_machine(output,case,args,built,fixture,module,timeout=180):
    output=Path(output);symbols=built['physical_binding']['symbols'];user=fixture['program']
    parent,child=socket.socketpair();bus='pci.0' if case['board']=='pc' else 'pcie.0'
    debug,trace=output/'debug.log',output/'hardware.log'
    argv=[str(args.qemu),'-machine',case['board'],'-accel','tcg','-cpu','qemu64','-smp','1',
        '-m',str(case['ram_mib'])+'M','-nodefaults','-no-user-config','-display','none','-serial','none','-no-reboot',
        '-kernel',built['executable']['image']['path'],
        '-blockdev',json.dumps(dict(driver='file',filename=fixture['image'],**{'node-name':'ext2-file','read-only':False,'auto-read-only':False})),
        '-blockdev',json.dumps(dict(driver='raw',file='ext2-file',**{'node-name':'ext2','read-only':False,'auto-read-only':False})),
        '-device','virtio-blk-pci-transitional,drive=ext2,num-queues=1,queue-size=1024,vectors=0,bus='+bus+',addr=4',
        '-chardev','file,id=debug,path='+str(debug),'-device','isa-debugcon,iobase=0xe9,chardev=debug',
        '-chardev','socket,id=qmp,fd='+str(child.fileno()),'-mon','chardev=qmp,mode=control',
        '-d','int','-D',str(trace)]
    if module is not None:argv+=['-initrd',str(module)]
    expected_snapshots=2 if case['kind']=='positive' else 1
    record=dict(command=argv,image=built['executable']['image'],snapshots=[],
        started_monotonic_ns=time.monotonic_ns(),timeout_seconds=timeout,
        termination_method='External read-only QMP observations and quit')
    support.write_json(output/'launch.json',record)
    stdout,stderr=(output/'qemu.stdout').open('wb'),(output/'qemu.stderr').open('wb')
    process=monitor=None
    try:
        process=subprocess.Popen(argv,cwd=ROOT,stdout=stdout,stderr=stderr,pass_fds=(child.fileno(),));child.close()
        monitor=support.QMP(parent,output/'qmp.jsonl');deadline,target=time.monotonic()+timeout,None
        predicted_pages=None
        while time.monotonic()<deadline and len(record['snapshots'])<expected_snapshots:
            assert process.poll() is None,('QEMU ended before PMM observation',process.returncode)
            runtime=monitor.physical(symbols['runtime_state'],32);reason=None
            if runtime[15]:
                assert case['kind']=='low-ram',('Unexpected runtime failure',runtime)
                reason='runtime-fail-stop'
            elif runtime[13]:
                if predicted_pages is None:predicted_pages=support.predict_live_user_pages(monitor,symbols,output)
                if monitor.physical(support.data_word_address(predicted_pages,support.DONE_OFFSET))[0]==user['token']:
                    assert case['kind']=='positive'
                    assert monitor.physical(support.data_word_address(predicted_pages,support.COUNTER_OFFSET))[0]==user['actual_syscall_goal']
                    ticks=monitor.physical(symbols['irq_state']+8)[0]
                    if target is None:target=ticks+3;record['idle_detection_ticks']=ticks
                    if ticks>=target:reason='user-owned-pause-loop'
            if reason:
                monitor.command('stop');text=monitor.human('info registers');cpu=support.cpu_registers(text)
                stable=(cpu['cpl']==3 and user['symbols']['user_pause']<=cpu['rip']<user['symbols']['user_pause_end']
                        if reason=='user-owned-pause-loop' else cpu['cpl']==0 and cpu['hlt']==1)
                if cpu['smm'] or not stable:
                    monitor.command('cont');time.sleep(0.01);continue
                assert monitor.command('query-status')['running'] is False
                snapshot=snapshot_machine(output/('snapshot-'+str(len(record['snapshots']))),monitor,built,case,cpu,text,argv,reason)
                record['snapshots'].append(snapshot);support.write_json(output/'machine.json',record)
                if len(record['snapshots'])<expected_snapshots:
                    target=snapshot['ticks']+8;monitor.command('cont')
            time.sleep(0.02)
        assert len(record['snapshots'])==expected_snapshots,'PMM guest observation timed out'
        monitor.command('quit');process.wait(timeout=10);assert process.returncode==0
        record.update(returncode=process.returncode,finished_monotonic_ns=time.monotonic_ns(),
            trace=support.identity(trace),debug=support.identity(debug))
        for index in range(expected_snapshots):
            (output/('snapshot-'+str(index))/'debug.log').write_bytes(debug.read_bytes())
    except BaseException as error:
        record['error']=repr(error)
        if process is not None and process.poll() is None:
            try:
                if monitor is not None:monitor.command('quit')
                process.wait(timeout=5)
            except BaseException:process.kill();process.wait(timeout=5)
        raise
    finally:
        if monitor is not None:monitor.close()
        else:parent.close();child.close()
        stdout.close();stderr.close();support.write_json(output/'machine.json',record)
    return record


def corruption_controls(snapshot,built,observation):
    """Alter retained copies only; each independent observation must refuse."""
    symbols=built['physical_binding']['symbols'];memory,_,_=timer.kernel_memory(snapshot,symbols)
    low=Path(snapshot['dumps']['low-memory']['file']['path']).read_bytes()
    extra=Path(snapshot['dumps']['extra-metadata']['file']['path']).read_bytes()
    work,metadata=symbols['pmm_work'],symbols['pmm_metadata'];used=observation['used_metadata_bytes']
    assert 0<used<4096
    edits=[('receipt-magic',work),('receipt-reserved',work+120),
        ('packet-window',work+128+16),('packet-map-row',work+128+64),
        ('init-reply-size',work+4320+8),('count-request',work+4352),('count-reply-sentinel',work+4400),
        ('staged-metadata-bitmap',work+4416+used-1),('published-metadata-bitmap',metadata+used-1),
        ('metadata-unused-tail',metadata+4095),('work-private-gap',work+4304),('work-unused-tail',work+12287),
        ('call-status',symbols['pmm_init_state']+8),('boot-canonical-row',symbols['boot_work']+3800),
        ('boot-retained-reservation',symbols['boot_work']+10016)]
    claim=symbols['user_memory_work'];details=observation['user_memory_claim']
    first,last=details['transitions'][0],details['transitions'][-1]
    edits.extend((('claim-magic',claim),('claim-page-count',claim+16),('claim-reserved',claim+224),
        ('claim-final-request',claim+256),('claim-final-count-reply',claim+296),
        ('claim-current-metadata',claim+320+first['bitmap_byte_offset']),
        ('claim-before-metadata',claim+4416+last['bitmap_byte_offset']),
        ('claim-staged-receipt',claim+8512+128),
        ('claim-private-gap',claim+312),('claim-unused-tail',claim+12287),
        ('claimed-official-bit',metadata+last['bitmap_byte_offset']),
        ('claimed-arena-free-count',metadata+first['arena_free_count_offset']),
        ('claim-call-status',symbols['user_memory_claim_state']+8)))
    edits.extend(('claim-page-'+name,claim+128+8*i) for i,name in enumerate(support.USER_FRAME_NAMES))
    edits.extend(('claim-arena-'+name,claim+176+8*i) for i,name in enumerate(support.USER_FRAME_NAMES))
    if observation['module_count']:
        edits.append(('packet-module-reservation',work+128+64+24*observation['canonical_rows']+16))
    results=[]
    for name,address in edits:
        changed=bytearray(memory);changed[address-symbols['__kernel_start']]^=1
        _,_,get=timer.kernel_memory(snapshot,symbols,bytes(changed))
        try:pmm.observe_pmm(get,symbols,low,extra,True)
        except AssertionError:results.append(dict(name=name,rejected=True,live_guest_modified=False))
        else:raise AssertionError('PMM observer accepted altered evidence: '+name)
    for name in support.USER_FRAME_NAMES:
        wrong_address=copy.deepcopy(snapshot)
        wrong_address['dumps']['allocated-user-'+name]['address']+=4096
        try:support.observe_allocated_user_memory(wrong_address,observation)
        except AssertionError:results.append(dict(name='allocated-'+name+'-dump-address',rejected=True,live_guest_modified=False))
        else:raise AssertionError('User memory observer accepted a dump at the wrong physical address')
    for name,address,mask in (('executable-user-page-write-bit',symbols['user_pt'],2),
            ('loader-alias-user-bit',symbols['copy_pt']+16*8,4),
            ('unpublished-loader-neighbour-accessed-bit',symbols['copy_pt']+21*8,32)):
        changed=bytearray(memory);changed[address-symbols['__kernel_start']]^=mask
        _,_,get=timer.kernel_memory(snapshot,symbols,bytes(changed))
        try:support.observe_paging(get,symbols,built['physical_binding'],True,snapshot['cpu'],
            physical_pages=observation['physical_pages'],claim_receipt=bytes.fromhex(observation['claim_receipt_hex']),loader_alias_retired=True)
        except AssertionError:results.append(dict(name=name,rejected=True,live_guest_modified=False))
        else:raise AssertionError('Paging observer accepted altered physical mapping evidence: '+name)
    for name,address in (('retirement-receipt-root',symbols['loader_alias_retire_receipt']+16),
            ('retirement-receipt-reserved',symbols['loader_alias_retire_receipt']+56),
            ('retirement-call-status',symbols['loader_alias_retire_state']+8)):
        changed=bytearray(memory);changed[address-symbols['__kernel_start']]^=1
        _,_,get=timer.kernel_memory(snapshot,symbols,bytes(changed))
        try:support.observe_loader_alias_retire(get,symbols,snapshot['cpu'],calls=1,retired=True)
        except AssertionError:results.append(dict(name=name,rejected=True,live_guest_modified=False))
        else:raise AssertionError('Retirement observer accepted altered receipt/state evidence: '+name)
    changed=bytearray(memory)
    struct.pack_into('<Q',changed,symbols['copy_pt']+16*8-symbols['__kernel_start'],
        observation['physical_pages'][1]|support.NX|3)
    _,_,get=timer.kernel_memory(snapshot,symbols,bytes(changed))
    try:support.observe_paging(get,symbols,built['physical_binding'],True,snapshot['cpu'],
        physical_pages=observation['physical_pages'],claim_receipt=bytes.fromhex(observation['claim_receipt_hex']),loader_alias_retired=True)
    except AssertionError:results.append(dict(name='retired-loader-alias-reintroduced',rejected=True,live_guest_modified=False))
    else:raise AssertionError('Paging observer accepted a reintroduced retired loader alias')
    return results


def run_case(output,case,args,built,frozen):
    output.mkdir();report=dict(case=case,status='FAIL',runtime_image=built['executable']['image'])
    def save():support.write_json(output/'report.json',report)
    try:
        user=timer.program(output/'program',frozen,case['variant'])
        fixture=support.make_disk(output/'disk',user,case['block_size'],frozen)
        disk_before=Path(fixture['image']).read_bytes();module=None
        if case['module_bytes']:
            module=output/'module.bin';module.write_bytes(secrets.token_bytes(case['module_bytes']))
        report.update(program=user,fixture=fixture,module=support.identity(module) if module else None);save()
        machine=run_machine(output,case,args,built,fixture,module);report['machine']=machine;save()
        text=(output/'hardware.log').read_text();all_events=hardware_events(text)
        events=[event for event in all_events if event['vector']==32]
        assert len(re.findall(r'^Servicing hardware INT=0x20$',text,re.M))==len(events)
        headers=re.findall(r'^\s*\d+: v=20 e=([0-9a-f]+) i=(\d+) cpl=(\d+)',text,re.M)
        assert len(headers)==len(events)
        assert all(error=='0000' and origin=='0' and cpl=='3' for error,origin,cpl in headers)
        assert all(event['vector']==32 for event in all_events if event['cpl']==3)
        observations=[];wanted=support.expected_calls(fixture) if case['kind']=='positive' else []
        for index,snapshot in enumerate(machine['snapshots']):
            directory=output/('snapshot-'+str(index))
            standard=support.observe(directory,built,fixture,snapshot,case['kind'],module)
            irq=timer.check_timer(snapshot,built,fixture,events,wanted) if wanted else None
            observations.append(dict(runtime=standard,pmm=standard['native_pmm'],timer=irq))
        controls=[];additional=work_irqs=0
        if wanted:
            first,second=machine['snapshots'];assert second['ticks']>=first['ticks']+8
            assert len(events)==second['ticks']
            work_irqs=sum(not user['symbols']['user_pause']<=event['rip']<user['symbols']['user_pause_end'] for event in events)
            assert work_irqs>=2,'Actual PIT service must coexist with the syscall workload'
            symbols=built['physical_binding']['symbols']
            _,at0,get0=timer.kernel_memory(first,symbols);_,at1,get1=timer.kernel_memory(second,symbols)
            for name,size in (('boot_work',16384),('pmm_work',12288),('pmm_metadata',4096),('pmm_init_state',16),
                ('user_memory_work',12288),('user_memory_claim_state',16),
                ('loader_alias_retire_state',16),('loader_alias_retire_receipt',64),('paging_request',320),('paging_receipt',32),
                ('runtime_state',256),('frame_bridge_context',13712),('user_first',8192),
                ('gs_descriptor',32),('process_state',32)):
                support.compare(get1(name,size),get0(name,size),'continued IRQ service preserves '+name)
            for name in support.USER_FRAME_NAMES:
                label='allocated-user-'+name
                support.compare(Path(second['dumps'][label]['file']['path']).read_bytes(),
                                Path(first['dumps'][label]['file']['path']).read_bytes(),
                                'continued IRQ service preserves whole '+name+' physical frame')
            support.compare(at1(symbols['syscall_top']-160,160),at0(symbols['syscall_top']-160,160),'retained last SYSCALL frame')
            controls=corruption_controls(second,built,observations[-1]['pmm'])
            additional=second['ticks']-first['ticks']
            if case['ram_mib']>64:
                assert max(row['end'] for row in observations[-1]['pmm']['arenas'])==pmm.HIGH
        else:
            assert not events and observations[0]['pmm']['native_calls']==0
            assert observations[0]['runtime']['snapshot_calls']==0
        assert Path(fixture['image']).read_bytes()==disk_before
        if module is not None:assert support.identity(module)==report['module']
        report.update(status='PASS',observations=observations,actual_syscalls=len(wanted),completed_returns=len(wanted),
            actual_cpl3_irqs=len(events),workload_irq_events=work_irqs,additional_idle_irqs=additional,
            pmminit_calls=observations[-1]['pmm']['native_calls'],initial_free_pages=observations[-1]['pmm']['initial_free_pages'],
            current_free_pages=observations[-1]['pmm']['current_free_pages'],
            physical_pages=observations[-1]['pmm']['physical_pages'],
            user_memory_claim_calls=observations[-1]['pmm']['user_memory_claim']['native_calls'],
            used_metadata_bytes=observations[-1]['pmm']['used_metadata_bytes'],
            actual_modules=observations[-1]['pmm']['actual_modules'],
            modules_intersecting_allocator_window=observations[-1]['pmm']['modules_intersecting_allocator_window'],
            observer_controls=controls,disk_unchanged=True,live_guest_memory_modified=False,
            post_claim_pmm_unchanged_across_resumed_irqs=bool(wanted),
            loader_alias_retirement=observations[-1]['runtime']['native_loader_alias_retire'],
            loader_alias_retirement_retained_across_resumed_irqs=bool(wanted),
            kernel_user_page_allocations_executed=observations[-1]['pmm']['user_memory_claim']['allocations'],
            kernel_stack_page_allocations_executed=int(bool(wanted)),
            kernel_page_frees_executed=0,full_linux_acceptance='HOLD')
    except BaseException as error:report['error']=repr(error);raise
    finally:save()
    return report


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('runtime-report','qemu','qemu-binary','output'):
        parser.add_argument('--'+name,type=Path,required=True)
    parser.add_argument('--smoke',action='store_true',help='Development-only PC/16MiB case')
    args=parser.parse_args()
    for name,value in vars(args).items():
        if isinstance(value,Path):setattr(args,name,value.resolve())
    built=support.runtime.verify_runtime(args.runtime_report)
    assert built['status']=='BUILT' and built['runtime_qualified'] is False
    assert built['native_pmm_binding'],'PMM graph and call must be bound before guest execution'
    assert built['native_linked_object_count']==built['native']['linked_object_count']==support.runtime.profile(built).NATIVE_OBJECT_COUNT
    coordinator=built['native_memory_start_binding']
    assert coordinator['native_export']=='native_disk_init_memory_start'
    assert coordinator['root_bytes']==[16384,61504,32] and coordinator['status_bits']==64
    assert coordinator['native_closed_graph_objects']==5 and coordinator['assembly_pmm_claim_calls']==0
    output=args.output;output.mkdir(parents=True,exist_ok=False)
    report=dict(schema='heptakernel.disk-init-pmm-runtime-qualification.v3',status='FAIL',output=str(output),
        runtime_report=support.identity(args.runtime_report),runtime_image=built['executable']['image'],
        source_inputs={},tools={},results=[],development_filtered=args.smoke,
        default_pmm_initialization_qualified=False,one_runtime_image_for_all_cases=True,
        external_qmp_observation_only=True,live_guest_memory_modified=False,
        default_six_user_page_allocation_qualified=False,full_linux_acceptance='HOLD',
        general_memory_management_qualified=False,smp_or_concurrent_allocation_qualified=False,
        scheduler_qualified=False,runtime_test_quota=False)
    def save():support.write_json(output/'report.json',report)
    try:
        sources={str(path.relative_to(ROOT)):support.identity(path) for path in ordinary.source_paths()}
        for name,row in sources.items():
            destination=output/'inputs'/name;destination.parent.mkdir(parents=True,exist_ok=True)
            content=(ROOT/name).read_bytes();assert sha(content)==row['sha256'];destination.write_bytes(content)
        tools={name:support.identity(executable(name)) for name in ('as','ld','objdump')}
        tools.update(python=support.identity(Path(sys.executable).resolve()),qemu=support.identity(args.qemu),
            qemu_binary=support.identity(args.qemu_binary))
        for name in ('mke2fs','debugfs','e2fsck'):tools[name]=support.identity(fixture_tools.executable(name))
        assert tools['qemu_binary']['sha256']==QEMU_SHA256
        commands=[];version=command(output,'qemu-version',[args.qemu,'--version'],commands).decode()
        assert '10.0.13' in version
        frozen=time.monotonic_ns();assert frozen>built['image_frozen_monotonic_ns']
        report.update(source_inputs=sources,tools=tools,commands=commands,all_inputs_frozen_monotonic_ns=frozen,
            program_generation_after_runtime_and_observer_freeze=True)
        support.write_json(output/'runtime-build-reference.json',dict(report=report['runtime_report'],
            image=report['runtime_image'],manifest=built['artifact_manifest'],
            external_native_artifacts_must_accompany_capsule=True));save()
        cases=[]
        for board in ('pc','q35'):
            for ram,variant,block_size,module_bytes in ((16,'a',1024,0),(32,'b',4096,1024),
                                                        (64,'a',1024,4096),(96,'b',4096,0)):
                cases.append(dict(name=board+'-'+str(ram)+'m',board=board,ram_mib=ram,variant=variant,
                    block_size=block_size,module_bytes=module_bytes,kind='positive'))
            cases.append(dict(name=board+'-8m-refused',board=board,ram_mib=8,variant='a',
                block_size=1024,module_bytes=0,kind='low-ram'))
        if args.smoke:cases=cases[:1]
        for case in cases:
            result=run_case(output/case['name'],case,args,built,frozen);report['results'].append(result);save()
        ordinary.verify_inputs(report)
        assert len({result['runtime_image']['sha256'] for result in report['results']})==1
        if not args.smoke:
            for board in ('pc','q35'):
                rows=[row for row in report['results'] if row['case']['board']==board and row['case']['kind']=='positive']
                assert [row['case']['ram_mib'] for row in rows]==[16,32,64,96]
                assert all(left['initial_free_pages']<right['initial_free_pages'] for left,right in zip(rows,rows[1:]))
        report.update(status='PASS',default_pmm_initialization_qualified=not args.smoke,
            default_six_user_page_allocation_qualified=not args.smoke,
            boots=len(report['results']),native_pmm_initializations=sum(row['pmminit_calls'] for row in report['results']),
            actual_stack_page_allocations=sum(row['kernel_stack_page_allocations_executed'] for row in report['results']),
            actual_user_page_allocations=sum(row['kernel_user_page_allocations_executed'] for row in report['results']),
            actual_page_frees=0,
            early_memory_refusals=sum(row['case']['kind']=='low-ram' for row in report['results']),
            actual_syscalls=sum(row['actual_syscalls'] for row in report['results']),
            completed_returns=sum(row['completed_returns'] for row in report['results']),
            actual_cpl3_irqs=sum(row['actual_cpl3_irqs'] for row in report['results']),
            additional_idle_irqs=sum(row['additional_idle_irqs'] for row in report['results']),
            observer_controls=sum(len(row['observer_controls']) for row in report['results']),
            actual_modules=sum(len(row['actual_modules']) for row in report['results']),
            actual_modules_intersecting_allocator_window=sum(row['modules_intersecting_allocator_window'] for row in report['results']),
            all_sources_tools_runtime_modules_and_disks_reread=True,artifact_manifest=artifact_manifest(output))
        ordinary.verify_inputs(report)
    except BaseException as error:report['error']=repr(error);raise
    finally:save()
    print(json.dumps(dict(status=report['status'],boots=report['boots'],
        native_pmm_initializations=report['native_pmm_initializations'],actual_syscalls=report['actual_syscalls'],
        actual_cpl3_irqs=report['actual_cpl3_irqs'],report=str(output/'report.json'))))

if __name__=='__main__':main()

