#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Normal TLS SET/GET and continuing IRQ0 on the complete 103-object image.

The host does not load a privileged object, change live guest state or kernel
instructions, or invoke any earlier corruption/fault campaign.
"""
from __future__ import annotations
import argparse,ast,json,re,socket,struct,subprocess,sys,time
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('Normal TLS runtime qualification requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import build_disk_init_tls_owner_runtime as runtime
import disk_init_tls_owner_runtime_support as oracle
import disk_init_runtime_support as support
import ext2_fixture_support as fixture_tools
from test_x86_syscall_capture import hardware_events
from test_x86_virtio_blk_legacy import QEMU_SHA256,command,executable
sha,identity,words,write_json=support.sha,support.identity,support.words,support.write_json
SCHEMA='heptakernel.disk-init-tls-owner-normal.v1'
DOC=ROOT/'docs/native-disk-init-tls-owner-normal.md'
CI_FILES={ROOT/'tools/record_disk_init_tls_owner_normal_ci.py',
    ROOT/'tools/archive_qualified_qemu.py',
    ROOT/'.github/workflows/native-hia-tls-owner-runtime-normal.yml',
    ROOT/'docs/native-disk-init-tls-owner-normal-ci.md'}


def source_paths():
    selected=set(runtime.source_paths())|{Path(__file__).resolve(),
        Path(oracle.__file__).resolve(),DOC,support.disk.USER_PROGRAM_TEMPLATE}|CI_FILES
    pending=[path for path in selected if path.suffix=='.py'];visited=set()
    while pending:
        path=pending.pop()
        if path in visited:continue
        visited.add(path)
        tree=ast.parse(path.read_bytes(),filename=str(path))
        for node in ast.walk(tree):
            names=([value.name for value in node.names] if isinstance(node,ast.Import)
                   else [node.module] if isinstance(node,ast.ImportFrom) and node.module else [])
            for name in names:
                parts=name.split('.')
                for directory in (ROOT/'tools',ROOT/'tests'):
                    candidate=directory.joinpath(*parts).with_suffix('.py')
                    if candidate.is_file():
                        candidate=candidate.resolve()
                        if candidate not in selected:selected.add(candidate);pending.append(candidate)
    assert all(path.is_relative_to(ROOT) and path.is_file() for path in selected)
    return sorted(selected)


def require_runtime(built):
    assert built['schema']==runtime.SCHEMA and built['status']=='STATIC_BUILT'
    assert built['runtime_qualified'] is built['default158_qualified'] is False
    assert built['native_linked_object_count']==103 and built['top_level_native_call_sites']==31
    static=built['static_bindings']
    assert static['whole_image_native_object_count']==103
    assert static['original_native_objects_preserved']==102
    assert static['direct_call_sites']==31 and static['preserved_tls_direct_call_sites']==30
    assert static['native_mixed_gate_receipt_kept_separate']
    assert len(static['original_control_bindings'])==30
    gate=built['native_mixed_prelink']
    assert gate['status']=='PASS' and gate['native_gate_pass']
    assert (gate['object_count'],gate['typed_record_count'],gate['external_relocations'])==(7,17,8)
    assert gate['complete_original_reference_bound'] and not gate['provider_objects_loaded']
    assert gate['actual_mixed_gate_entries']==31
    for name,size in (('boot',65536),('fault',16384),('syscall',262144),('irq',262144)):
        proof=static[name+'_stack_proof']
        assert proof['status']=='PASS' and proof['native_regions']==103
        assert proof['minimum_capacity_multiple']==3 and proof['additional_reserve_bytes']==4096
        assert proof['configured_stack_bytes']==size
        assert proof['required_stack_bytes']==3*proof['maximum_stack_bytes']+4096<=size
    irq=static['irq_stack_proof']
    assert irq['maximum_stack_bytes']==max(168,184+irq['provider_transitive_bound_bytes'])
    assert static['conditional_callback_IF_exclusion']['complete_syscall_inventory']==103
    assert static['conditional_callback_IF_exclusion']['no_native_or_callback_IF_enable_before_final_iret']
    assert static['syscall_stack_proof']==irq['complete_syscall_stack_proof']
    symbols=built['physical_binding']['symbols']
    assert symbols['system_context']==0x401000
    assert symbols['system_context_end']==0x401000+122880
    assert symbols['irq_top']-symbols['irq_stack']==262144
    assert symbols['syscall_top']-symbols['syscall_stack']==262144
    assert built['native']['tls_timer_irq']['status']=='COMPILED'
    return dict(whole_image_objects=103,exact_native_call_sites=31,
        original_objects_preserved=102,full_static_report_schema=built['schema'],
        mixed_gate=identity(built['native_mixed_prelink_report']['path']),
        complete_four_stack_policy=static['four_stack_extents'],
        conditional_IF_exclusion_sha256=sha(json.dumps(
            static['conditional_callback_IF_exclusion'],sort_keys=True,separators=(',',':')).encode()),
        general_task_identity_or_nested_interrupt_authority=False)


def verify_inputs(report):
    built=runtime.verify_runtime(report['runtime_report']['path'])
    assert built['status']=='STATIC_BUILT'
    assert identity(report['runtime_report']['path'])==report['runtime_report']
    assert require_runtime(built)==report['runtime_static_binding']
    assert set(report['source_inputs'])=={str(path.relative_to(ROOT)) for path in source_paths()}
    output=Path(report['output'])
    for relative,row in report['source_inputs'].items():
        assert identity(ROOT/relative)==row
        assert (output/'inputs'/relative).read_bytes()==(ROOT/relative).read_bytes()
    for row in report['tools'].values():assert identity(row['path'])==row
    return built


def memory_reader(machine,symbols):
    row=machine['dumps']['kernel-memory'];payload=Path(row['file']['path']).read_bytes()
    assert identity(row['file']['path'])==row['file']
    assert row['address']==symbols['__kernel_start'] and len(payload)==row['bytes']
    def at(address,size):
        offset=address-row['address'];assert 0<=offset and offset+size<=len(payload)
        return payload[offset:offset+size]
    def get(name,size):return at(symbols[name],size)
    return at,get


def snapshot_machine(output,monitor,built,cpu,cpu_text,argv):
    output.mkdir();symbols=built['physical_binding']['symbols']
    cpu_path=output/'cpu-registers.txt';cpu_path.write_bytes(cpu_text.encode('utf-8'))
    pic_path=output/'pic-registers.txt';pic_path.write_bytes(monitor.human('info pic').encode('utf-8'))
    result=dict(command=argv,readonly_media=False,stopped_reason='user-owned-pause-loop',cpu=cpu,
        cpu_registers_snapshot=identity(cpu_path),pic_registers_snapshot=identity(pic_path),
        stopped_monotonic_ns=time.monotonic_ns(),dumps={})
    ranges=[('low-memory',0,1048576),
        ('kernel-memory',symbols['__kernel_start'],symbols['__kernel_end']-symbols['__kernel_start']),
        ('extra-metadata',symbols['__kernel_end'],0x5df000-symbols['__kernel_end']),
        ('dma-reservation',0x5df000,0xb000),('context-reservation',0x5ef000,0x2000),
        ('snapshot-reservation',0x7ff000,0x402000)]
    for name,address,size in ranges:
        result['dumps'][name]=monitor.dump(address,size,output/(name+'.bin'))
    support.dump_allocated_user_memory(monitor,result,symbols,output)
    write_json(output/'machine.json',result)
    return result


def verify_readonly_monitor(path):
    requests=[]
    for line in Path(path).read_text().splitlines():
        row=json.loads(line)
        if row['kind']!='request':continue
        value=row['value'];name=value['execute']
        assert name in ('qmp_capabilities','query-status','stop','cont','quit','human-monitor-command')
        if name=='human-monitor-command':
            text=value['arguments']['command-line']
            assert (text in ('info registers','info pic')
                    or re.fullmatch(r'xp /\d+gx 0x[0-9a-f]+',text)
                    or re.fullmatch(r'pmemsave 0x[0-9a-f]+ \d+ "[^"\r\n]+"',text)),text
        requests.append(value)
    assert any(row['execute']=='cont' for row in requests)
    assert requests[-1]['execute']=='quit'
    return dict(requests=len(requests),all_requests_read_or_stop_resume_quit=True,
                guest_memory_or_register_writes=False,log=identity(path))


def run_machine(output,board,qemu,built,fixture,timeout=300):
    """Two CPL3 boundaries of one unchanged image and one continuing machine."""
    output=Path(output);symbols=built['physical_binding']['symbols'];user=fixture['program']
    state_address=symbols['irq_state'];parent,child=socket.socketpair()
    bus='pci.0' if board=='pc' else 'pcie.0';debug,trace=output/'debug.log',output/'hardware.log'
    argv=[str(qemu),'-machine',board,'-accel','tcg','-cpu','qemu64','-smp','1','-m','64M',
        '-nodefaults','-no-user-config','-display','none','-serial','none','-no-reboot',
        '-kernel',built['executable']['image']['path'],
        '-blockdev',json.dumps(dict(driver='file',filename=fixture['image'],
            **{'node-name':'ext2-file','read-only':False,'auto-read-only':False})),
        '-blockdev',json.dumps(dict(driver='raw',file='ext2-file',
            **{'node-name':'ext2','read-only':False,'auto-read-only':False})),
        '-device','virtio-blk-pci-transitional,drive=ext2,num-queues=1,queue-size=1024,vectors=0,bus='+bus+',addr=4',
        '-chardev','file,id=debug,path='+str(debug),'-device','isa-debugcon,iobase=0xe9,chardev=debug',
        '-chardev','socket,id=qmp,fd='+str(child.fileno()),'-mon','chardev=qmp,mode=control',
        '-d','int','-D',str(trace)]
    record=dict(command=argv,image=built['executable']['image'],snapshots=[],
        started_monotonic_ns=time.monotonic_ns(),timeout_seconds=timeout,qemu_started=False,
        termination_method='External QMP stop, resume, second stop, then quit')
    write_json(output/'launch.json',record)
    stdout,stderr=(output/'qemu.stdout').open('wb'),(output/'qemu.stderr').open('wb')
    process=monitor=None
    try:
        process=subprocess.Popen(argv,cwd=ROOT,stdout=stdout,stderr=stderr,pass_fds=(child.fileno(),))
        started=dict(qemu_started=True,pid=process.pid,command=argv,
                     confirmed_monotonic_ns=time.monotonic_ns())
        record['qemu_started']=True
        write_json(output/'qemu-started.json',started)
        record['process_start']=identity(output/'qemu-started.json')
        write_json(output/'machine.json',record)
        child.close();monitor=support.QMP(parent,output/'qmp.jsonl')
        deadline,target=time.monotonic()+timeout,None;predicted_pages=None
        while time.monotonic()<deadline and len(record['snapshots'])<2:
            assert process.poll() is None,('QEMU exited before observation',process.returncode)
            state=monitor.physical(symbols['runtime_state'],32)
            assert not state[15] and state[2]!=16,('Unexpected runtime stop/exit',state)
            if state[13] and predicted_pages is None:
                predicted_pages=support.predict_live_user_pages(monitor,symbols,output)
            if state[13] and monitor.physical(support.data_word_address(predicted_pages,support.DONE_OFFSET))[0]==user['token']:
                assert monitor.physical(support.data_word_address(predicted_pages,support.COUNTER_OFFSET))[0]==user['actual_syscall_goal']
                ticks=monitor.physical(state_address+8)[0]
                if target is None:target=ticks+3;record['idle_detection_ticks']=ticks
                if ticks>=target:
                    monitor.command('stop')
                    cpu_text=monitor.human('info registers');cpu=support.cpu_registers(cpu_text)
                    if cpu['smm'] or cpu['cpl']!=3 or not(user['symbols']['user_pause']<=cpu['rip']<user['symbols']['user_pause_end']):
                        monitor.command('cont');time.sleep(0.01);continue
                    assert monitor.command('query-status')['running'] is False
                    ordinal=len(record['snapshots'])
                    snapshot=snapshot_machine(output/('snapshot-'+str(ordinal)),monitor,built,cpu,cpu_text,argv)
                    snapshot['ticks']=monitor.physical(state_address+8)[0]
                    write_json(output/('snapshot-'+str(ordinal))/'machine.json',snapshot)
                    record['snapshots'].append(snapshot);write_json(output/'machine.json',record)
                    if ordinal==0:target=snapshot['ticks']+8;monitor.command('cont')
            time.sleep(0.02)
        assert len(record['snapshots'])==2,'Two-boundary nonzero-GS timer observation timed out'
        monitor.command('quit');process.wait(timeout=10);assert process.returncode==0
        assert debug.read_bytes()==b''
        record.update(returncode=process.returncode,finished_monotonic_ns=time.monotonic_ns(),
            trace=identity(trace),debug=identity(debug))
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
        stdout.close();stderr.close();write_json(output/'machine.json',record)
    record['readonly_monitor']=verify_readonly_monitor(output/'qmp.jsonl')
    write_json(output/'machine.json',record)
    return record


def hardware_tls_events(text):
    """Add independent visible selector/base observations to original IRQ parsing."""
    headings=list(re.finditer(
        r'^\s*\d+: v=([0-9a-f]+) e=([0-9a-f]+).*?cpl=(\d) IP=([0-9a-f]+):([0-9a-f]+)',
        text,re.M|re.I))
    events=hardware_events(text);assert len(headings)==len(events)
    for index,(heading,event) in enumerate(zip(headings,events,strict=True)):
        end=headings[index+1].start() if index+1<len(headings) else len(text)
        block=text[heading.end():end]
        if event['cpl']!=3:continue
        for name in ('fs','gs'):
            matches=re.findall(r'^'+name+r'\s*=([0-9a-f]+)\s+([0-9a-f]+)\s+',block,re.M|re.I)
            assert len(matches)==1,(index,name)
            event[name+'_selector'],event[name+'_base']=(int(value,16) for value in matches[0])
        origin=re.search(r'\bi=(\d+)\b',heading[0])
        assert origin is not None
        event['origin']=int(origin[1])
    return events


def visible_tls(text):
    values={}
    for name in ('fs','gs'):
        rows=re.findall(r'^'+name+r'\s*=([0-9a-f]+)\s+([0-9a-f]+)\s+',text,re.M|re.I)
        assert len(rows)==1,name
        selector,base=(int(value,16) for value in rows[0])
        values[name+'_selector']=selector;values[name+'_base']=base
    return [values['fs_base'],values['gs_base'],values['fs_selector'],values['gs_selector']]


def compare(actual,expected,label):
    assert actual==expected,(label,len(actual),sha(actual),len(expected),sha(expected))
    return dict(bytes=len(actual),sha256=sha(actual))


def observe_snapshot(output,built,fixture,snapshot,events,*,save_expected,fault_events):
    symbols=built['physical_binding']['symbols'];program=fixture['program']
    at,get=memory_reader(snapshot,symbols)
    low=Path(snapshot['dumps']['low-memory']['file']['path']).read_bytes()
    extra=Path(snapshot['dumps']['extra-metadata']['file']['path']).read_bytes()
    pmm=support.pmm_observer.observe_pmm(get,symbols,low,extra,True)
    actual_frames=support.read_user_frames(snapshot,pmm)
    wanted=oracle.model(program,symbols,pmm['physical_pages'])
    for name in ('data','stack','copy','owner'):
        path=output/('expected-'+name+'.bin')
        if save_expected:path.write_bytes(wanted[name])
        else:assert path.read_bytes()==wanted[name]
    trace=output/'expected-requests-and-owner.json'
    if save_expected:write_json(trace,wanted['observations'])
    else:assert json.loads(trace.read_bytes())==wanted['observations']
    compare(actual_frames['code'],Path(program['path']).read_bytes()[:4096],'complete unchanged user code page')
    actual_data=b''.join(actual_frames['data'+str(i)] for i in range(4))
    actual_owner=at(symbols['system_context']+oracle.OWNER_OFFSET,oracle.OWNER_BYTES)
    completed=struct.unpack_from('<Q',actual_data,support.COUNTER_OFFSET)[0]
    assert completed==len(wanted['observations'])
    roots={
        'data':compare(actual_data,wanted['data'],'complete user DATA'),
        'stack':compare(actual_frames['stack'],wanted['stack'],'complete user STACK'),
        'copy':compare(get('user_first',4096),wanted['copy'],'complete legacy COPY'),
        'owner':compare(actual_owner,wanted['owner'],'complete protected TLS owner')}
    compare(get('user_second',4096),bytes(4096),'unused COPY neighbour')
    compare(get('process_state',32),bytes(32),'same live original process')
    compare(at(symbols['system_context']+119040,160),bytes(160),'settled original NONBLOCK sidecar')
    compare(at(symbols['system_context']+120224,2656),bytes(2656),'remaining unowned context tail')
    last=wanted['observations'][-1]
    compare(at(symbols['syscall_top']-160,160),bytes.fromhex(last['raw_after']),'complete last captured syscall frame')
    compare(get('saved',128),bytes.fromhex(last['saved']),'complete last original getpid saved request')
    compare(get('captured_frame',8),words(symbols['syscall_top']-160),'actual protected captured-frame slot')
    diagnostics=struct.unpack('<64Q',get('runtime_state',512))
    assert diagnostics[2]==11 and diagnostics[3]==diagnostics[15]==0
    assert diagnostics[4]==diagnostics[5]==len(wanted['observations'])
    assert diagnostics[13]==1 and diagnostics[14]==1
    assert diagnostics[23]==diagnostics[25]==symbols['syscall_top']-160
    assert diagnostics[24]==symbols['syscall_top']-224
    descriptor=words(symbols['syscall_callback'],symbols['syscall_top'],
                     symbols['native_disk_init_tls_irq_callback'],symbols['irq_state'])
    compare(get('gs_descriptor',32),descriptor,'complete actual owner-aware descriptor')
    request=words(2,symbols['__kernel_start'],symbols['__kernel_end'],symbols['syscall_callback'],
                  symbols['syscall_stack'],symbols['syscall_top'],symbols['user_context'],0,
                  symbols['native_disk_init_tls_irq_callback'],symbols['irq_state'])
    compare(get('user_context_request',80),request,'immutable original context request with selected callback')
    compare(get('user_context',192),descriptor+bytes(120)+words(
        program['entry'],0x43,0x202,support.USER_RSP,0x3b),'complete original initial context')
    compare(get('user_context_state',16),words(1,0),'original context publication call')
    cpu=snapshot['cpu'];seeds=program['timer_idle_registers']
    assert tuple(cpu[name] for name in oracle.ORDER)==tuple(seeds[name] for name in oracle.ORDER)
    assert (cpu['cpl'],cpu['cs'],cpu['ss'],cpu['rsp'],cpu['rfl'])==(3,0x43,0x3b,support.USER_RSP,0x202)
    assert cpu['cr3']==symbols['pml4'] and cpu['cr2']==0 and not cpu['smm']
    cpu_text=Path(snapshot['cpu_registers_snapshot']['path']).read_text()
    actual_tls=visible_tls(cpu_text)
    assert actual_tls==wanted['tuple_after'] and actual_tls[1]!=0
    state=struct.unpack('<32Q',get('irq_state',256));ticks=state[1]
    assert ticks==snapshot['ticks'] and 0<ticks<=len(events)
    assert state[:1]==(1,) and state[2:6]==(1,0,ticks+1,0)
    assert state[6:12]==(symbols['gs_descriptor'],symbols['irq_top']-160,11932,0,
                         wanted['tuple_after'][1],0)
    event=events[ticks-1]
    assert (event['vector'],event['error'],event['origin'],event['cpl'],event['cs'])==(32,0,0,3,0x43)
    assert program['symbols']['user_pause']<=event['rip']<program['symbols']['user_pause_end']
    assert tuple(event['registers'][name] for name in oracle.ORDER)==tuple(seeds[name] for name in oracle.ORDER)
    assert event['registers']['rsp']==support.USER_RSP and event['rflags']==0x202
    assert [event['fs_base'],event['gs_base'],event['fs_selector'],event['gs_selector']]==actual_tls
    raw=tuple(seeds[name] for name in oracle.ORDER)+(event['rip'],0x43,0x10202,support.USER_RSP,0x3b)
    assert state[12:]==raw
    compare(at(symbols['irq_top']-160,160),words(*raw),'complete saved resident IRQ frame')
    mapping,paging=support.observe_paging(get,symbols,built['physical_binding'],True,cpu,
        physical_pages=pmm['physical_pages'],
        claim_receipt=bytes.fromhex(pmm['claim_receipt_hex']),loader_alias_retired=True,
        anonymous_initialized=True)
    startup=dict(pmm=pmm,paging=paging,page_mappings=mapping,
        loader_alias=support.observe_loader_alias_retire(get,symbols,cpu,calls=1,status=0,retired=True),
        cr3=support.observe_cr3_reload(get,symbols,True,cpu),
        pic=support.observe_pic_mask(get,symbols,True,snapshot),
        descriptors=support.observe_descriptors(get,symbols,True),
        activation=support.observe_activation(get,symbols,cpu),
        elf_pages=support.observe_elf_pages(get,program,True))
    parsed=runtime.native.image_elf(Path(built['executable']['linked']['path']).read_bytes())
    text_rows=[]
    for name,section in parsed['sections'].items():
        if section['flags']&2 and not section['flags']&1 and section['type']!=8 and section['size']:
            row=compare(at(section['address'],section['size']),section['data'],
                        'complete loaded read-only section '+name)
            text_rows.append(dict(name=name,address=section['address'],**row))
    assert any(row['name']=='.text' for row in text_rows)
    return json.loads(json.dumps(dict(status='PASS',roots=roots,startup=startup,loaded_readonly_sections=text_rows,
        actual_completed_returns=completed,
        actual_resident_tls_serial=struct.unpack_from('<Q',actual_owner,48)[0],
        actual_user_tls_tuple=actual_tls,actual_ticks=ticks,last_irq_event=event,
        user_return_record_bytes=160*len(wanted['observations']),
        get_snapshot_payload_bytes=8*len(wanted['get_rows']),
        get_snapshot_guard_bytes=32*len(wanted['get_rows']),
        fs_selector_record_bytes=8*len(wanted['observations']),
        exact_owner_bytes_compared=1024,immutable_plan_bytes_compared=160,
        retained_set_receipt_bytes_compared=128,original_copy_request_plan_bytes_compared=256,
        all15_idle_GPRs_compared=True,whole_current_irq_frame160_compared=True,
        whole_last_syscall_frame160_compared=True,expected_initial_physical_pages=pmm['physical_pages'],
        admitted_original_usercopy_paths_expected=wanted['admitted_original_usercopy_paths'],
        original_usercopy_import_counter_instrumented=False,
        set_requests=len(wanted['set_rows']),get_requests=len(wanted['get_rows']),
        legacy_getpid_requests=wanted['legacy_getpid_calls'],
        expected_per_call_owner_rows_are_not_direct_observations=True,
        current_owner_serial_and_completion_compared=True,
        old_APPLIED_record_used_as_standalone_authority=False,
        active_kernel_gs_checked_by_bound_capture_and_timer=True,
        inactive_kernel_gs_msr_independently_read_by_HMP=False,
        hardware_irq_origin_checked=True,normal_recorded_faults=len(fault_events),
        allowed_hardware_tuples=wanted['allowed_hardware_tuples']),sort_keys=True))


def observe_case(output,built,fixture,machine,*,save_expected):
    raw=Path(machine['trace']['path']).read_text()
    assert identity(machine['trace']['path'])==machine['trace']
    all_events=hardware_tls_events(raw)
    fault_events=[event for event in all_events if event['vector']<32]
    assert not fault_events,('Recorded architectural exception at any CPL',fault_events)
    unexpected=[event for event in all_events if event['vector']!=32]
    assert not unexpected,('Only the admitted normal IRQ0 event is expected',unexpected)
    events=[event for event in all_events if event['vector']==32]
    assert len(re.findall(r'^Servicing hardware INT=0x20$',raw,re.M))==len(events)
    assert all(event['cpl']==3 and event['origin']==0 and event['error']==0 for event in events)
    assert len(events)==len(all_events)
    assert len(machine['snapshots'])==2
    assert len(events)==machine['snapshots'][-1]['ticks']
    observations=[observe_snapshot(output/('snapshot-'+str(index)),built,fixture,snapshot,events,
                                   save_expected=save_expected,fault_events=fault_events)
                  for index,snapshot in enumerate(machine['snapshots'])]
    program=fixture['program'];allowed={tuple(row) for row in observations[0]['allowed_hardware_tuples']}
    ready=program['symbols']['tls_selectors_ready'];early=[]
    for event in events:
        assert program['entry']<=event['rip']<program['symbols']['user_pause_end']
        if event['rip']<ready:
            # Before the two explicit user selector loads, the original cold
            # timer requires user GS base zero. Inherited visible selectors
            # are retained as observations and receive no equality credit.
            assert event['gs_base']==0
            early.append(event)
        else:
            assert (event['fs_base'],event['gs_base'],event['fs_selector'],event['gs_selector']) in allowed
    work=[event for event in events
          if not(program['symbols']['user_pause']<=event['rip']<program['symbols']['user_pause_end'])]
    nonzero=[event for event in work if event['gs_base']!=0]
    assert len(nonzero)>=2,'Real nonzero-user-GS IRQs must interleave with the ordinary syscall workload'
    first,second=machine['snapshots']
    assert second['ticks']>=first['ticks']+8
    symbols=built['physical_binding']['symbols']
    at0,get0=memory_reader(first,symbols);at1,get1=memory_reader(second,symbols)
    intervals=[('runtime_state',512),('system_context',122880),('user_first',8192),
               ('gs_descriptor',32),('process_state',32),
               ('boot_stack',65536),('fault_stack',16384),('syscall_stack',262144)]
    preservation=[]
    for name,size in intervals:
        row=compare(get1(name,size),get0(name,size),'additional IRQs preserve '+name)
        preservation.append(dict(name=name,address=symbols[name],**row))
    compare(at1(symbols['syscall_top']-160,160),at0(symbols['syscall_top']-160,160),
            'additional IRQs preserve last complete syscall frame')
    for name in support.USER_FRAME_NAMES:
        label='allocated-user-'+name
        left=Path(first['dumps'][label]['file']['path']).read_bytes()
        right=Path(second['dumps'][label]['file']['path']).read_bytes()
        compare(right,left,'additional IRQs preserve complete '+name+' physical page')
    assert observations[0]['actual_user_tls_tuple']==observations[1]['actual_user_tls_tuple']
    assert observations[0]['actual_user_tls_tuple'][1]!=0
    return dict(status='PASS',snapshots=observations,actual_syscall_returns=observations[0]['actual_completed_returns'],
        actual_tls_invocations=observations[0]['actual_resident_tls_serial'],
        actual_set_requests=observations[0]['set_requests'],
        actual_get_requests=observations[0]['get_requests'],
        actual_legacy_getpid_requests=observations[0]['legacy_getpid_requests'],
        actual_cpl3_irqs=len(events),actual_workload_irqs=len(work),
        actual_parsed_hardware_events=len(all_events),normal_recorded_faults=len(fault_events),
        actual_pre_initialization_irqs=len(early),
        pre_initialization_irq_events=early,
        inherited_selector_values_before_source_boundary_qualified=False,
        actual_nonzero_gs_workload_irqs=len(nonzero),
        additional_idle_irqs=second['ticks']-first['ticks'],
        whole_idle_preserved_intervals=preservation,
        normal_subject_calls_counted_from_user_return_journal=True,
        no_extra_return_credit_from_second_snapshot=True,
        two_snapshots_do_not_double_count_syscall_returns=True,
        actual_runtime_test_oracle=False,privileged_host_executions=0,
        deliberate_guest_faults=0,guest_memory_or_register_mutation=False,
        modified_kernel_instruction_execution=False)


def verify_program(program):
    assert identity(program['path'])=={key:program[key] for key in ('path','bytes','sha256')}
    for name in ('source','object','linked','syscall_plan','pathname_inputs',
                 'original_source','original_program_record'):
        assert identity(program[name]['path'])==program[name]
    for row in program['commands']:
        assert row['exit']==0
        for name in ('stdout','stderr'):
            assert sha(Path(row[name]).read_bytes())==row[name+'_sha256']
    assert json.loads((Path(program['source']['path']).parent/'tls-program.json').read_bytes())==program
    return program


def run_case(output,case,args,built,frozen):
    output.mkdir()
    result=dict(case=case,status='FAIL',runtime_image=built['executable']['image'])
    def save():write_json(output/'report.json',result)
    try:
        program=oracle.user_program(output/'program',frozen,case['variant'])
        fixture=support.make_disk(output/'disk',program,case['block_size'],frozen)
        disk_path=Path(fixture['image']);disk_before=disk_path.read_bytes()
        assert program['created_monotonic_ns']>frozen
        assert program['generated_after_runtime_and_observer_freeze']
        assert sha(disk_before)==fixture['image_sha256']
        result.update(program=program,fixture=fixture,disk_before=identity(disk_path),
            fresh_user_and_disk_after_native_image_freeze=True)
        save()
        machine=run_machine(output,case['board'],args.qemu,built,fixture)
        result['machine']=machine;save()
        observations=observe_case(output,built,fixture,machine,save_expected=True)
        assert disk_path.read_bytes()==disk_before
        verify_program(program)
        assert json.loads((output/'disk/runtime-fixture.json').read_bytes())==fixture
        result.update(status='PASS',observations=observations,disk_unchanged=True,
            backing_disk_bytes_compared=len(disk_before),external_qmp_quit=True)
    except BaseException as error:
        result.update(status='FAIL',normal_cpl3_subset_qualified=False,error=repr(error))
        raise
    finally:save()
    return result


def failure_counts(output,results):
    attempts=list(Path(output).glob('*/launch.json'))
    starts=[]
    for path in Path(output).glob('*/qemu-started.json'):
        row=json.loads(path.read_bytes())
        assert row['qemu_started'] and row['pid']>0 and row['confirmed_monotonic_ns']>0
        starts.append(identity(path))
    assert len(starts)<=len(attempts)
    completed=[row for row in results if row['status']=='PASS']
    unknown=len(attempts)-len(starts)
    return dict(qemu_launch_attempts=len(attempts),known_qemu_starts=len(starts),
        unconfirmed_qemu_launch_attempts=unknown,confirmed_start_receipts=starts,
        guest_boots=len(starts) if unknown==0 else None,
        guest_boot_count_complete=unknown==0,
        completed_case_count=len(completed),
        known_completed_syscall_returns=sum(row['observations']['actual_syscall_returns'] for row in completed),
        actual_syscall_returns=None,actual_tls_invocations=None,
        total_subject_entries_known=False)


def inventory(output):
    output=Path(output);records={}
    for path in sorted(output.rglob('*')):
        assert not path.is_symlink(),path
        if not path.is_file() or path in (output/'report.json',output/'artifact-manifest.json'):continue
        raw=path.read_bytes()
        records[str(path.relative_to(output))]=dict(bytes=len(raw),sha256=sha(raw))
    return records


def save_manifest(output):
    records=inventory(output)
    path=Path(output)/'artifact-manifest.json'
    write_json(path,records)
    assert json.loads(path.read_bytes())==records==inventory(output)
    return dict(file=identity(path),files=len(records),complete_file_set_reread=True)


def verify_manifest(output,receipt):
    path=Path(output)/'artifact-manifest.json'
    assert identity(path)==receipt['file']
    recorded=json.loads(path.read_bytes())
    assert len(recorded)==receipt['files'] and recorded==inventory(output)
    assert receipt['complete_file_set_reread'] is True


def scope():
    return dict(runtime_qualified=False,default158_qualified=False,
        default_kernel_replacement=False,original_runtime_matrix_execution_credit=False,
        general_task_identity_or_scheduler_qualified=False,successful_exec_qualified=False,
        unknown_arch_prctl_options_qualified=False,NMI_SMI_SMP_or_migration_qualified=False,
        arbitrary_user_selector_or_FSGSBASE_mutation_qualified=False,
        exception_recovery_qualified=False,full_linux_acceptance='HOLD',
        privileged_host_executions=0,deliberate_guest_faults=0,
        protected_or_invalid_memory_probes=0,changed_kernel_instruction_executions=0)


def total_counts(results):
    observations=[row['observations'] for row in results]
    fields=('actual_syscall_returns','actual_tls_invocations','actual_set_requests',
        'actual_get_requests','actual_legacy_getpid_requests','actual_cpl3_irqs',
        'actual_workload_irqs','actual_nonzero_gs_workload_irqs','additional_idle_irqs',
        'actual_parsed_hardware_events','normal_recorded_faults')
    values={name:sum(row[name] for row in observations) for name in fields}
    values['guest_boots']=len(results)
    values['actual_cpl3_snapshots']=sum(len(row['snapshots']) for row in observations)
    for name in ('data','stack','copy','owner'):
        values['whole_'+name+'_bytes_compared']=sum(
            snapshot['roots'][name]['bytes'] for row in observations for snapshot in row['snapshots'])
    values['whole_kernel_readonly_bytes_compared']=sum(
        section['bytes'] for row in observations for snapshot in row['snapshots']
        for section in snapshot['loaded_readonly_sections'])
    return values


def verify(report_or_path):
    if isinstance(report_or_path,(str,Path)):
        path=Path(report_or_path).resolve();report=json.loads(path.read_bytes())
        assert path.parent==Path(report['output'])
    else:report=report_or_path
    assert report['schema']==SCHEMA and report['status']=='PASS'
    assert report['normal_cpl3_subset_qualified'] and report['nonzero_user_gs_timer_normal_subset_qualified']
    for name,value in scope().items():assert report[name]==value
    output=Path(report['output']);built=verify_inputs(report)
    cases=[dict(name=board+'-'+variant,board=board,variant=variant,
                block_size=1024 if variant=='a' else 4096)
           for board in ('pc','q35') for variant in ('a','b')]
    assert [row['case'] for row in report['results']]==cases
    for row in report['results']:
        case_output=output/row['case']['name']
        assert row['status']=='PASS' and json.loads((case_output/'report.json').read_bytes())==row
        verify_program(row['program'])
        fixture=row['fixture'];assert fixture['program']==row['program']
        assert json.loads((case_output/'disk/runtime-fixture.json').read_bytes())==fixture
        assert identity(fixture['image'])==row['disk_before']
        assert sha(Path(fixture['image']).read_bytes())==fixture['image_sha256']
        assert row['runtime_image']==built['executable']['image']
        machine=row['machine']
        assert json.loads((case_output/'machine.json').read_bytes())==machine
        assert machine['returncode']==0 and len(machine['snapshots'])==2 and machine['qemu_started']
        assert identity(case_output/'qemu-started.json')==machine['process_start']
        started=json.loads((case_output/'qemu-started.json').read_bytes())
        assert started['qemu_started'] and started['pid']>0 and started['command']==machine['command']
        assert started['confirmed_monotonic_ns']>=machine['started_monotonic_ns']
        assert verify_readonly_monitor(case_output/'qmp.jsonl')==machine['readonly_monitor']
        for name in ('trace','debug'):assert identity(machine[name]['path'])==machine[name]
        assert not Path(machine['debug']['path']).read_bytes()
        for snapshot in machine['snapshots']:
            for value in snapshot['dumps'].values():assert identity(value['file']['path'])==value['file']
            for name in ('cpu_registers_snapshot','pic_registers_snapshot'):
                assert identity(snapshot[name]['path'])==snapshot[name]
        assert observe_case(case_output,built,fixture,machine,save_expected=False)==row['observations']
    totals=total_counts(report['results'])
    for name,value in totals.items():assert report[name]==value
    assert (totals['guest_boots'],totals['actual_cpl3_snapshots'])==(4,8)
    assert (totals['actual_syscall_returns'],totals['actual_tls_invocations'],
            totals['actual_set_requests'],totals['actual_get_requests'],
            totals['actual_legacy_getpid_requests'])==(84,72,32,40,12)
    assert totals['normal_recorded_faults']==0
    assert totals['actual_parsed_hardware_events']==totals['actual_cpl3_irqs']
    assert report['replay_additional_guest_boots']==report['replay_additional_subject_calls']==0
    assert report['all_sources_tools_images_and_artifacts_reread'] is True
    assert report['new_native_compiler_invocations']==0
    verify_manifest(output,report['artifact_manifest'])
    return report


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--runtime-report',type=Path)
    parser.add_argument('--qemu',type=Path)
    parser.add_argument('--qemu-binary',type=Path)
    parser.add_argument('--output',type=Path)
    parser.add_argument('--verify',type=Path)
    args=parser.parse_args()
    if args.verify is not None:
        assert not any((args.runtime_report,args.qemu,args.qemu_binary,args.output))
        report=verify(args.verify)
        print(json.dumps(dict(status='PASS',verified_report=identity(args.verify),
            additional_guest_boots=0,additional_subject_calls=0),sort_keys=True))
        return
    if not all((args.runtime_report,args.qemu,args.qemu_binary,args.output)):
        parser.error('normal execution needs --runtime-report --qemu --qemu-binary --output')
    args.runtime_report=args.runtime_report.resolve()
    args.qemu=executable(args.qemu);args.qemu_binary=executable(args.qemu_binary)
    built=runtime.verify_runtime(args.runtime_report)
    binding=require_runtime(built)
    output=args.output.resolve();output.mkdir(parents=True,exist_ok=False)
    report=dict(schema=SCHEMA,status='RUNNING',output=str(output),
        runtime_report=identity(args.runtime_report),runtime_image=built['executable']['image'],
        runtime_static_binding=binding,results=[],source_inputs={},tools={},
        normal_cpl3_subset_qualified=False,nonzero_user_gs_timer_normal_subset_qualified=False,
        one_unchanged_kernel_image_for_all_cases=True,fresh_programs_after_native_freeze=True,
        observer_goal_not_read_by_kernel=True,runtime_completion_protocol=False,
        live_guest_memory_or_register_writes=False,external_readonly_qmp_observation=True,
        new_native_compiler_invocations=0,guest_boots=0,
        actual_syscall_returns=None,actual_tls_invocations=None,**scope())
    def save():write_json(output/'report.json',report)
    try:
        sources={str(path.relative_to(ROOT)):identity(path) for path in source_paths()}
        for relative,row in sources.items():
            target=output/'inputs'/relative;target.parent.mkdir(parents=True,exist_ok=True)
            raw=(ROOT/relative).read_bytes();assert sha(raw)==row['sha256'];target.write_bytes(raw)
        tools={name:identity(executable(name)) for name in ('as','ld','objdump')}
        tools.update(python=identity(Path(sys.executable).resolve()),
            qemu=identity(args.qemu),qemu_binary=identity(args.qemu_binary))
        for name in ('mke2fs','debugfs','e2fsck'):
            tools[name]=identity(fixture_tools.executable(name))
        assert tools['qemu_binary']['sha256']==QEMU_SHA256
        commands=[]
        version=command(output,'qemu-version',[args.qemu,'--version'],commands).decode()
        assert '10.0.13' in version
        frozen=time.monotonic_ns()
        assert frozen>built['image_frozen_monotonic_ns']
        report.update(source_inputs=sources,tools=tools,commands=commands,
            all_inputs_frozen_monotonic_ns=frozen)
        write_json(output/'runtime-build-reference.json',dict(
            report=report['runtime_report'],image=report['runtime_image'],
            manifest=built['artifact_manifest'],
            complete_external_native_and_gate_artifacts_must_accompany_capsule=True))
        save()
        cases=[dict(name=board+'-'+variant,board=board,variant=variant,
                    block_size=1024 if variant=='a' else 4096)
               for board in ('pc','q35') for variant in ('a','b')]
        for case in cases:
            report['results'].append(run_case(output/case['name'],case,args,built,frozen))
            save()
        verify_inputs(report)
        totals=total_counts(report['results'])
        report.update(status='PASS',normal_cpl3_subset_qualified=True,
            nonzero_user_gs_timer_normal_subset_qualified=True,**totals,
            replay_additional_guest_boots=0,replay_additional_subject_calls=0,
            all_sources_tools_images_and_artifacts_reread=True,
            artifact_manifest=save_manifest(output))
        verify(report)
    except BaseException as error:
        report.update(status='FAIL',normal_cpl3_subset_qualified=False,
            nonzero_user_gs_timer_normal_subset_qualified=False,error=repr(error),
            **failure_counts(output,report['results']))
        raise
    finally:save()
    print(json.dumps({key:report[key] for key in (
        'status','guest_boots','actual_cpl3_snapshots','actual_syscall_returns',
        'actual_tls_invocations','actual_set_requests','actual_get_requests',
        'actual_legacy_getpid_requests','actual_cpl3_irqs','additional_idle_irqs',
        'whole_owner_bytes_compared','normal_cpl3_subset_qualified',
        'nonzero_user_gs_timer_normal_subset_qualified','runtime_qualified',
        'default158_qualified')},sort_keys=True))


if __name__=='__main__':main()
