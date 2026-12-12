#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Observe native IRQ0 service in disk-loaded init across two live boundaries.

QMP stops, resumes and stops the same process. CPU interrupt records, native
raw frames and returned userspace registers are independent observations.
No interrupt quota, completion interrupt or test request enters the kernel.
"""
from __future__ import annotations
import argparse,copy,json,re,socket,struct,subprocess,sys,time
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('Native qualification requires Python assertions')
import disk_init_runtime_support as support
import test_disk_init_runtime as original
import ext2_fixture_support as fixture_tools
from test_x86_syscall_capture import hardware_events
from test_x86_virtio_blk_legacy import QEMU_SHA256,artifact_manifest,command,executable
ROOT,sha,words=support.ROOT,support.sha,support.words
ORDER=tuple(support.raw.RAW_ORDER)
CANARIES=tuple(((i+1)*0x1111<<48)|((i+1)*0x10101010) for i in range(14))


def program(output,frozen,variant):
    """Independent user delays, complete syscall results and stable idle GPRs."""
    output=Path(output);base=support.user_program(output,frozen,variant)
    source=Path(base['source']['path']).read_text()
    assert source.count('user_loop:\n')==source.count('user_pause:\n')==1
    source=source.replace('user_loop:\n','''user_loop:
    movl $262144,%ecx
.Ltimer_user_delay:
    pause
    loop .Ltimer_user_delay
''')
    seeds=dict(zip(ORDER,CANARIES+(base['token'],)))
    prepare=f'    movq ${support.USER_RSP},%rsp\n    pushq $0x202\n    popfq\n'
    prepare+=''.join(f'    movabsq ${seeds[name]},%{name}\n' for name in ORDER)
    source=source.replace('user_pause:\n',prepare+'user_pause:\n')
    source_path,obj,linked=(output/name for name in ('timer-user.S','timer-user.o','timer-user.elf'))
    source_path.write_text(source);commands=[]
    fixture_tools.command(output,'assemble-timer-user',['as','--64','-I',output,'-o',obj,source_path],commands)
    fixture_tools.command(output,'link-timer-user',['ld','-nostdlib','-z','noexecstack',
        '-Ttext='+hex(base['entry']),'--entry=_start','-o',linked,obj],commands)
    fixture_tools.command(output,'disassemble-timer-user',['objdump','-dr',linked],commands)
    parsed=support.elf(linked.read_bytes());code=parsed['sections']['.text']['data']
    symbols={name:parsed['symbols'][name]['value'] for name in base['symbols']}
    assert symbols['_start']==symbols['user_page']==base['entry']
    assert symbols['user_return']==symbols['user_syscall']+2
    assert base['entry_offset']+len(code)<=4096
    assert code[symbols['user_syscall']-base['entry']:symbols['user_return']-base['entry']]==b'\x0f\x05'
    image=bytearray(Path(base['path']).read_bytes())
    image[base['entry_offset']:4096]=bytes(4096-base['entry_offset'])
    image[base['entry_offset']:base['entry_offset']+len(code)]=code
    struct.pack_into('<Q',image,64+32,base['entry_offset']+len(code))
    assert support.disk.elf_oracle.reference(bytes(image))==0
    target=output/'timer-init.elf';target.write_bytes(image)
    result=dict(base,path=str(target),sha256=sha(image),symbols=symbols,
        source=support.identity(source_path),object=support.identity(obj),linked=support.identity(linked),
        code_sha256=sha(code),code_bytes=len(code),code_file_bytes=base['entry_offset']+len(code),
        timer_idle_registers=seeds,timer_idle_flags=0x202,user_delay_iterations=262144,
        base_program_record=support.identity(output/'program.json'),commands=base['commands']+commands,
        completion='User-owned persistent loop; external QMP observes continued timer service')
    support.write_json(output/'timer-program.json',result);return result


def kernel_memory(snapshot,symbols,supplied=None):
    content=supplied if supplied is not None else Path(snapshot['dumps']['kernel-memory']['file']['path']).read_bytes()
    begin=symbols['__kernel_start']
    def at(address,size):
        assert begin<=address and address+size<=begin+len(content)
        return content[address-begin:address-begin+size]
    return content,at,lambda name,size:at(symbols[name],size)


def snapshot_machine(output,monitor,built,cpu,cpu_text,argv):
    output.mkdir();symbols=built['physical_binding']['symbols']
    cpu_path=output/'cpu-registers.txt';cpu_path.write_bytes(cpu_text.encode('utf-8'))
    pic_path=output/'pic-registers.txt';pic_path.write_bytes(monitor.human('info pic').encode('utf-8'))
    record=dict(command=argv,readonly_media=False,stopped_reason='user-owned-pause-loop',cpu=cpu,
        cpu_registers_snapshot=support.identity(cpu_path),pic_registers_snapshot=support.identity(pic_path),
        stopped_monotonic_ns=time.monotonic_ns(),dumps={})
    ranges=[('low-memory',0,1048576),
        ('kernel-memory',symbols['__kernel_start'],symbols['__kernel_end']-symbols['__kernel_start']),
        ('extra-metadata',symbols['__kernel_end'],0x3ff000-symbols['__kernel_end']),
        ('dma-reservation',0x3ff000,0xb000),('context-reservation',0x4ff000,0x2000),
        ('snapshot-reservation',0x7ff000,0x402000)]
    for name,address,size in ranges:
        record['dumps'][name]=monitor.dump(address,size,output/(name+'.bin'))
    support.dump_allocated_user_memory(monitor,record,symbols,output)
    support.write_json(output/'machine.json',record);return record


def run_machine(output,board,qemu,built,fixture,timeout=180):
    """Observe two complete CPL3 boundaries without writing guest memory."""
    output=Path(output);symbols=built['physical_binding']['symbols'];user=fixture['program']
    state_address=symbols['irq_state'];parent,child=socket.socketpair()
    bus='pci.0' if board=='pc' else 'pcie.0';debug,trace=output/'debug.log',output/'hardware.log'
    argv=[str(qemu),'-machine',board,'-accel','tcg','-cpu','qemu64','-smp','1','-m','64M',
        '-nodefaults','-no-user-config','-display','none','-serial','none','-no-reboot',
        '-kernel',built['executable']['image']['path'],
        '-blockdev',json.dumps(dict(driver='file',filename=fixture['image'],**{'node-name':'ext2-file','read-only':False,'auto-read-only':False})),
        '-blockdev',json.dumps(dict(driver='raw',file='ext2-file',**{'node-name':'ext2','read-only':False,'auto-read-only':False})),
        '-device','virtio-blk-pci-transitional,drive=ext2,num-queues=1,queue-size=1024,vectors=0,bus='+bus+',addr=4',
        '-chardev','file,id=debug,path='+str(debug),'-device','isa-debugcon,iobase=0xe9,chardev=debug',
        '-chardev','socket,id=qmp,fd='+str(child.fileno()),'-mon','chardev=qmp,mode=control',
        '-d','int','-D',str(trace)]
    record=dict(command=argv,image=built['executable']['image'],snapshots=[],
        started_monotonic_ns=time.monotonic_ns(),timeout_seconds=timeout,
        termination_method='External QMP stop, resume, second stop, then quit')
    support.write_json(output/'launch.json',record)
    stdout,stderr=(output/'qemu.stdout').open('wb'),(output/'qemu.stderr').open('wb')
    process=monitor=None
    try:
        process=subprocess.Popen(argv,cwd=ROOT,stdout=stdout,stderr=stderr,pass_fds=(child.fileno(),));child.close()
        monitor=support.QMP(parent,output/'qmp.jsonl');deadline,target=time.monotonic()+timeout,None
        predicted_pages=None
        while time.monotonic()<deadline and len(record['snapshots'])<2:
            assert process.poll() is None,('QEMU exited before observation',process.returncode)
            runtime=monitor.physical(symbols['runtime_state'],32)
            assert not runtime[15],('Runtime fail-stop',runtime)
            if runtime[13] and predicted_pages is None:
                predicted_pages=support.predict_live_user_pages(monitor,symbols,output)
            if runtime[13] and monitor.physical(support.data_word_address(predicted_pages,support.DONE_OFFSET))[0]==user['token']:
                ticks=monitor.physical(state_address+8)[0]
                if target is None:
                    target=ticks+3;record['idle_detection_ticks']=ticks
                if ticks>=target:
                    monitor.command('stop');cpu_text=monitor.human('info registers');cpu=support.cpu_registers(cpu_text)
                    if cpu['smm'] or cpu['cpl']!=3 or not(user['symbols']['user_pause']<=cpu['rip']<user['symbols']['user_pause_end']):
                        monitor.command('cont');time.sleep(0.01);continue
                    assert monitor.command('query-status')['running'] is False
                    ordinal=len(record['snapshots'])
                    snapshot=snapshot_machine(output/('snapshot-'+str(ordinal)),monitor,built,cpu,cpu_text,argv)
                    snapshot['ticks']=monitor.physical(state_address+8)[0]
                    record['snapshots'].append(snapshot);support.write_json(output/'machine.json',record)
                    if len(record['snapshots'])==1:
                        target=snapshot['ticks']+8;monitor.command('cont')
            time.sleep(0.02)
        assert len(record['snapshots'])==2,'Two-boundary timer observation timed out'
        monitor.command('quit');process.wait(timeout=10);assert process.returncode==0
        record.update(returncode=process.returncode,finished_monotonic_ns=time.monotonic_ns(),
                      trace=support.identity(trace),debug=support.identity(debug))
        assert debug.read_bytes()==b''
        for ordinal in range(2):(output/('snapshot-'+str(ordinal))/'debug.log').write_bytes(debug.read_bytes())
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


def check_timer(snapshot,built,fixture,events,wanted,supplied=None):
    symbols=built['physical_binding']['symbols'];_,at,get=kernel_memory(snapshot,symbols,supplied)
    state=struct.unpack('<32Q',get('irq_state',256));ticks=state[1]
    assert ticks==snapshot['ticks'] and 0<ticks<=len(events)
    assert state[:1]==(1,) and state[2:6]==(1,0,ticks+1,0)
    assert state[6:12]==(symbols['gs_descriptor'],symbols['irq_top']-160,11932,0,0,0)
    assert symbols['irq_top']-symbols['irq_stack']==262144
    user=fixture['program'];event=events[ticks-1]
    assert (event['vector'],event['error'],event['cpl'],event['cs'])==(32,0,3,0x43)
    assert user['symbols']['user_pause']<=event['rip']<user['symbols']['user_pause_end']
    expected_regs=tuple(user['timer_idle_registers'][name] for name in ORDER)
    assert tuple(event['registers'][name] for name in ORDER)==expected_regs
    assert event['registers']['rsp']==support.USER_RSP and event['rflags']==0x202
    raw=expected_regs+(event['rip'],0x43,0x10202,support.USER_RSP,0x3b)
    assert state[12:]==raw,('Last complete native IRQ frame',state[12:],raw)
    support.compare(at(symbols['irq_top']-160,160),words(*raw),'Actual resident IRQ stack equals saved frame')
    descriptor=words(symbols['syscall_callback'],symbols['syscall_top'],symbols['native_disk_init_timer_irq'],symbols['irq_state'])
    support.compare(get('gs_descriptor',32),descriptor,'Complete shared descriptor')
    support.compare(at(symbols['syscall_top']-160,160),wanted[-1]['raw_after'],'Independent last syscall frame survives IRQs')
    support.compare(get('saved',128),wanted[-1]['saved'],'Independent last syscall request survives IRQs')
    cpu=snapshot['cpu'];assert tuple(cpu[name] for name in ORDER)==expected_regs
    assert (cpu['cpl'],cpu['cs'],cpu['ss'],cpu['gs'],cpu['rsp'],cpu['rfl'])==(3,0x43,0x3b,0x3b,support.USER_RSP,0x202)
    assert cpu['cr3']==symbols['pml4'] and cpu['cr2']==0 and not cpu['smm']
    text=Path(snapshot['cpu_registers_snapshot']['path']).read_text()
    gs=re.findall(r'^GS\s*=([0-9a-f]+)\s+([0-9a-f]+)\s+',text,re.M|re.I)
    assert len(gs)==1 and tuple(int(x,16) for x in gs[0])==(0x3b,0)
    diagnostics=struct.unpack('<32Q',get('runtime_state',256))
    assert diagnostics[2]==11 and diagnostics[3]==diagnostics[15]==0
    assert diagnostics[4]==diagnostics[5]==user['actual_syscall_goal']
    low=Path(snapshot['dumps']['low-memory']['file']['path']).read_bytes()
    extra=Path(snapshot['dumps']['extra-metadata']['file']['path']).read_bytes()
    pmm=support.pmm_observer.observe_pmm(get,symbols,low,extra,True)
    frames=support.read_user_frames(snapshot,pmm)
    data=b''.join(frames[f'data{i}'] for i in range(4))
    assert struct.unpack_from('<Q',data,support.COUNTER_OFFSET)[0]==len(wanted)
    return dict(status='PASS',ticks=ticks,arms=state[4],divisor=state[8],last_irq_event=event,
        complete_raw160_compared=True,all15_returned_registers_compared=True,
        resident_irq_stack_matches_saved_frame=True,descriptor32_compared=True,
        last_syscall_frame_independently_compared=True,user_gs_base=0,
        full_irq_stack_ownership_size=262144,user_rsp=support.USER_RSP,
        rf_observation='Raw saved RF checked exactly; preentry trace and resumed user state are distinct observations')


def corruption_controls(snapshot,built,fixture,events,wanted):
    symbols=built['physical_binding']['symbols'];memory,_,_=kernel_memory(snapshot,symbols);state=symbols['irq_state']
    edits=(('tick-count',state+8),('arm-count',state+32),('reserved-word',state+40),
        ('saved-irq-gpr',state+96),('resident-irq-gpr',symbols['irq_top']-160),
        ('shared-syscall-prefix',symbols['gs_descriptor']+8),('last-syscall-gpr',symbols['syscall_top']-160))
    checks=[]
    for name,address in edits:
        changed=bytearray(memory);changed[address-symbols['__kernel_start']]^=1
        try:check_timer(snapshot,built,fixture,events,wanted,bytes(changed))
        except AssertionError:checks.append(dict(name=name,rejected=True))
        else:raise AssertionError('Timer observer accepted changed evidence: '+name)
    changed_cpu=copy.deepcopy(snapshot);changed_cpu['cpu']['r15']^=1
    try:check_timer(changed_cpu,built,fixture,events,wanted)
    except AssertionError:checks.append(dict(name='returned-cpu-gpr',rejected=True))
    else:raise AssertionError('Timer observer accepted changed returned register')
    return checks


def run_case(output,board,variant,block_size,args,built,frozen):
    output.mkdir();report=dict(status='FAIL',board=board,variant=variant,runtime_image=built['executable']['image'])
    try:
        user=program(output/'program',frozen,variant)
        fixture=support.make_disk(output/'disk',user,block_size,frozen)
        disk_before=Path(fixture['image']).read_bytes()
        machine=run_machine(output,board,args.qemu,built,fixture)
        raw_trace=(output/'hardware.log').read_text();all_events=hardware_events(raw_trace)
        events=[event for event in all_events if event['vector']==32]
        assert len(re.findall(r'^Servicing hardware INT=0x20$',raw_trace,re.M))==len(events)
        headers=re.findall(r'^\s*\d+: v=20 e=([0-9a-f]+) i=(\d+) cpl=(\d+)',raw_trace,re.M)
        assert len(headers)==len(events) and all(error=='0000' and origin=='0' and cpl=='3' for error,origin,cpl in headers)
        assert all(event['vector']==32 for event in all_events if event['cpl']==3)
        assert len(events)==machine['snapshots'][-1]['ticks']
        work_events=[event for event in events if not(user['symbols']['user_pause']<=event['rip']<user['symbols']['user_pause_end'])]
        assert len(work_events)>=2,'Actual IRQ service must interleave with the syscall workload'
        wanted=support.expected_calls(fixture);observations=[]
        for index,snapshot in enumerate(machine['snapshots']):
            directory=output/('snapshot-'+str(index))
            standard=support.observe(directory,built,fixture,snapshot,'positive')
            timer=check_timer(snapshot,built,fixture,events,wanted)
            observations.append(dict(runtime=standard,timer=timer))
        first,second=machine['snapshots'];assert second['ticks']>=first['ticks']+8
        symbols=built['physical_binding']['symbols'];_,at0,get0=kernel_memory(first,symbols);_,at1,get1=kernel_memory(second,symbols)
        for name,size in (('runtime_state',256),('frame_bridge_context',13712),('user_first',8192),
                          ('pmm_work',12288),('pmm_metadata',4096),('user_memory_work',12288),('user_memory_claim_state',16),
                          ('loader_alias_retire_state',16),('loader_alias_retire_receipt',64),('paging_request',320),('paging_receipt',32),
                          ('gs_descriptor',32),('process_state',32)):
            support.compare(get1(name,size),get0(name,size),'Resumed timer preserves '+name)
        for name in support.USER_FRAME_NAMES:
            label='allocated-user-'+name
            support.compare(Path(second['dumps'][label]['file']['path']).read_bytes(),
                            Path(first['dumps'][label]['file']['path']).read_bytes(),
                            'Additional IRQ service preserves complete '+name+' physical frame')
        support.compare(at1(symbols['syscall_top']-160,160),at0(symbols['syscall_top']-160,160),
                        'Last syscall frame unchanged across additional IRQs')
        controls=corruption_controls(second,built,fixture,events,wanted)
        assert Path(fixture['image']).read_bytes()==disk_before
        report.update(status='PASS',program=user,fixture=fixture,machine=machine,observations=observations,
            actual_cpl3_irqs=len(events),workload_irq_events=len(work_events),
            additional_idle_irqs=second['ticks']-first['ticks'],actual_syscalls=user['actual_syscall_goal'],
            completed_returns=len(wanted),native_callback_no_quota=True,runtime_completion_protocol=False,
            observer_controls=controls,disk_unchanged=True,hardware_irq_origin_checked=True)
    except BaseException as error:report['error']=repr(error);raise
    finally:support.write_json(output/'report.json',report)
    return report


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('runtime-report','qemu','qemu-binary','output'):parser.add_argument('--'+name,type=Path,required=True)
    args=parser.parse_args()
    for name,value in vars(args).items():setattr(args,name,value.resolve())
    built=support.runtime.verify_runtime(args.runtime_report)
    assert built['status']=='BUILT' and built['runtime_qualified'] is False
    output=args.output;output.mkdir(parents=True,exist_ok=False)
    report=dict(schema='heptakernel.disk-init-timer-qualification.v1',status='FAIL',output=str(output),
        runtime_report=support.identity(args.runtime_report),runtime_image=built['executable']['image'],
        full_linux_acceptance='HOLD',default_timer_runtime_qualified=False,results=[],scheduler_qualified=False,
        nested_nmi_smp_or_fpu_qualified=False,one_runtime_image_for_all_cases=True,runtime_irq_quota=False,
        external_qmp_observation_only=True,physical_hardware_qualified=False)
    save=lambda:support.write_json(output/'report.json',report)
    try:
        sources={str(path.relative_to(ROOT)):support.identity(path) for path in original.source_paths()}
        for name,row in sources.items():
            target=output/'inputs'/name;target.parent.mkdir(parents=True,exist_ok=True)
            content=(ROOT/name).read_bytes();assert sha(content)==row['sha256'];target.write_bytes(content)
        tools={name:support.identity(executable(name)) for name in ('as','ld','objdump')}
        tools.update(python=support.identity(Path(sys.executable).resolve()),qemu=support.identity(args.qemu),qemu_binary=support.identity(args.qemu_binary))
        for name in ('mke2fs','debugfs','e2fsck'):tools[name]=support.identity(fixture_tools.executable(name))
        assert tools['qemu_binary']['sha256']==QEMU_SHA256
        commands=[];assert '10.0.13' in command(output,'qemu-version',[args.qemu,'--version'],commands).decode()
        frozen=time.monotonic_ns();assert frozen>built['image_frozen_monotonic_ns']
        report.update(source_inputs=sources,tools=tools,commands=commands,all_inputs_frozen_monotonic_ns=frozen);save()
        for board in ('pc','q35'):
            for variant,block_size in (('a',1024),('b',4096)):
                row=run_case(output/(board+'-'+variant),board,variant,block_size,args,built,frozen)
                report['results'].append(row);save()
        original.verify_inputs(report)
        report.update(status='PASS',default_timer_runtime_qualified=True,boots=len(report['results']),
            actual_syscalls=sum(row['actual_syscalls'] for row in report['results']),
            completed_returns=sum(row['completed_returns'] for row in report['results']),
            actual_cpl3_irqs=sum(row['actual_cpl3_irqs'] for row in report['results']),
            additional_idle_irqs=sum(row['additional_idle_irqs'] for row in report['results']),
            observer_controls=sum(len(row['observer_controls']) for row in report['results']),artifact_manifest=artifact_manifest(output))
        original.verify_inputs(report)
    except BaseException as error:report['error']=repr(error);raise
    finally:save()
    print(json.dumps({key:report[key] for key in ('status','boots','actual_syscalls','actual_cpl3_irqs','additional_idle_irqs')}))


if __name__=='__main__':main()
