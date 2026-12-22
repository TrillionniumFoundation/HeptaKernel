#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent whole-root observation of real captured CPL3 directory calls."""
from __future__ import annotations
from collections import Counter
import struct,sys
if not __debug__ or sys.flags.optimize:raise SystemExit('CPL3 observations require assertions')
import ext2_dir_owned_count_budget_cpl3_build as build
reference=build.reference
enumeration=reference.enumeration
fd=enumeration.fd
MASK,sha=build.MASK,build.sha


def compact(value):
    if isinstance(value,bytes):return dict(bytes=len(value),hex=value.hex())
    if isinstance(value,dict):return {str(k):compact(v) for k,v in value.items()}
    if isinstance(value,(tuple,list)):return [compact(v) for v in value]
    return value


def cases():
    images={row['name']:row for row in build.fd_guest.cases()}
    owners=reference.owner_fixture();f=reference.raw_frame;edge=0x40008000
    definitions=[
        ('signed-low32-budget',images['tombstones'],
            [f(count=0x80000000,address=MASK),f(count=MASK,address=MASK),
             f(count=1<<32,address=MASK),f(number=(0xfeed<<32)|217,descriptor=0xbeef<<32,count=(1<<32)+24),
             f(number=(1<<63)|217,count=(1<<32)+4096),f(count=0,address=MASK)],()),
        ('large-4097-EOF',images['tombstones'],
            [f(count=4097),f(count=8192,address=MASK),f(count=0xffffffff,address=MASK)],()),
        ('large-INTMAX-EOF',images['tombstones'],
            [f(count=0x7fffffff),f(count=0x7fffffff,address=MASK)],()),
        ('NUL-fault-before-body-retry',images['tombstones'],
            [f(address=edge-20,count=24),f(count=24),f()],()),
        ('partial-second-NUL-retry',images['tombstones'],
            [f(address=edge-49),f(),f(address=MASK,count=0)],()),
        ('cross-page-shared-cursor',images['tombstones'],
            [f(address=0x40005000-13,count=24),f(descriptor=1,address=0x40004100,count=32),
             f(address=0x40004200),f(descriptor=1,address=MASK,count=0)],((2,32,0,0,0),)),
        ('badfd-readonly-code-retry',images['tombstones'],
            [f(descriptor=7,address=MASK,count=MASK),f(address=0x40000080),f()],()),
        ('real-root-8192-continuation',images['real-1024'],[f(count=8192) for _ in range(8)],()),
    ]
    result=[]
    for name,image,frames,extra in definitions:
        row=build.make_case(name,image,owners,frames,extra)
        row.update(input_frames=list(frames),initial_physical=dict(row['physical']),finish_frame=build.finish_frame(len(frames)))
        result.append(row)
    assert len({r['name'] for r in result})==8
    return result


def drive(case,visit,capture,setup):
    current=dict(raw=case['raw'],system=case['system'],owner=case['owner'],physical=dict(case['physical']))
    counts,transactions=Counter(),[]
    def step(entry,index,code,expected,events=()):
        counts[build.ENTRY_LABELS[entry]]+=1
        actual=visit(entry,index,code,expected,events)
        assert set(actual)=={'raw','system','owner','physical'}
        return actual
    current=step(0,MASK,0,current)
    for entry,nr,descriptor,argument,count in case['setup']:
        before=fd.request(current['owner'],nr,descriptor,argument,count)
        code,owner,stage=fd.oracle(build.fd_guest.ENTRIES[entry],case['image'],before,
            current['system'][reference.STAGE:reference.STAGE+4096],
            linear_return=len(case['payload']),linear_payload=case['payload'])
        assert code<1<<63
        system=bytearray(current['system']);system[reference.STAGE:reference.STAGE+4096]=stage
        current=step(entry+1,MASK,code,dict(current,owner=owner,system=bytes(system)))
    current=step(9,MASK,0,current);setup()
    current=dict(current,physical=build.user_entry_stack(current['physical'],case))
    for index,frame in enumerate(case['frames']):
        current=dict(current,raw=frame);current=capture('entry',index,frame,current)
        code,raw,system,owner=reference.begin(frame,current['system'],current['owner'])
        assert code==reference.NEED_PROBE
        current=step(4,index,code,dict(current,raw=raw,system=system,owner=owner))
        code,owner,system=enumeration.probe(case['image'],current['owner'],current['system'],
            linear_return=len(case['payload']),linear_payload=case['payload'])
        assert code in (0,1)
        current=step(5,index,code,dict(current,owner=owner,system=system))
        action,raw,system,owner,pages,events=reference.copy(current['raw'],current['system'],current['owner'],current['physical'])
        assert action in (reference.COMPLETE,reference.NEED_REPLAY)
        current=step(6,index,action,dict(raw=raw,system=system,owner=owner,physical=pages),events)
        if action==reference.NEED_REPLAY:
            code,owner,system=enumeration.replay(case['image'],current['owner'],current['system'],
                linear_return=len(case['payload']),linear_payload=case['payload'])
            assert code==0
            current=step(7,index,code,dict(current,owner=owner,system=system))
            action,raw,system,owner,pages,last_events=reference.copy(current['raw'],current['system'],current['owner'],current['physical'])
            assert action==reference.COMPLETE
            current=step(8,index,action,dict(raw=raw,system=system,owner=owner,physical=pages),last_events)
            events=[*events,*last_events]
        assert reference.control_get(current['system'],'fatal_reason')==0
        returned=reference.get(current['raw'],112)
        assert returned<=4096 or returned>=1<<63
        assert current['raw'][:112]==frame[:112] and current['raw'][120:]==frame[120:]
        assert not any(e.get('injected_control') for e in events)
        current=capture('return',index,current['raw'],current)
        transactions.append(dict(index=index,raw_count=reference.get(frame,88),
            internal_budget=reference.effective_budget(reference.get(frame,88)),return_code=returned,
            cursor=reference.get(current['owner'],fd.STATE+384+16),generation=reference.get(current['owner'],fd.STATE+384),
            completed_records=reference.control_get(current['system'],'completed_records'),
            copy_fault=reference.control_get(current['system'],'copy_fault'),
            independent_model_operation_counts=dict(Counter(e['operation'] for e in events)),
            actual_internal_provider_calls_instrumented=False))
        current=dict(current,physical=build.verify_user_observation_bytes(current['physical'],current['raw'],index,case))
    current=dict(current,raw=case['finish_frame'])
    current=capture('entry',len(case['frames']),case['finish_frame'],current)
    assert transactions[-1]['cursor']==len(case['payload']),('incomplete selected walk',case['name'])
    records=sum(t['completed_records'] for t in transactions)
    assert records==len(fd.coordinator.live_records(case['image'],case['payload']))
    return dict(entries=dict(counts),transactions=transactions,complete_selected_directory_walk=True,
        directory_record_count=records,expected_capture_entries=len(case['frames'])+1,expected_user_returns=len(case['frames']),
        final_raw_sha256=sha(current['raw']),final_system_sha256=sha(current['system']),final_owner_sha256=sha(current['owner']),
        final_physical={hex(p):sha(raw) for p,raw in current['physical'].items()},retained_states_consumed=True)


def preflight(case):
    return dict(drive(case,lambda e,i,c,x,v:x,lambda k,i,f,x:x,lambda:None),
                mode='independent-model-only',actual_guest_executions=0,actual_native_calls=0)


def observe(trace,case,binding,linked):
    roots=build.root_specs(case);root_bytes=sum(size for _,_,size in roots)
    record_bytes=256+root_bytes;capture_bytes=256+160+root_bytes
    at=ordinal=cap_count=ret_count=0;tables=case['tables'];observations=[];captures=[]
    sectors=len(case['image'])//512
    def read_roots(expected,label):
        nonlocal at,tables
        actual,pages,receipts={},{},[]
        for name,address,size in roots:
            seen=trace[at:at+size];assert len(seen)==size
            if name in ('raw','system','owner'):
                guard={'raw':b'\x93','system':b'\xa1','owner':b'\x5a'}[name]*32
                wanted=guard+expected[name]+guard;actual[name]=seen[32:-32]
            elif name=='tables':
                build.physical.compare_tables(seen,tables);tables=seen;wanted=seen
            elif name.startswith('physical-'):
                page=address+32;wanted=build.physical_root(page,expected['physical']);pages[page]=seen[32:-32]
            else:
                assert name in ('stack-guard','declared-end-guard')
                wanted=b'\xc7'*64 if name=='stack-guard' else b'\xac'*4096
            assert seen==wanted,('complete root',label,name,next((i for i,(a,b) in enumerate(zip(seen,wanted)) if a!=b),None))
            receipts.append(dict(name=name,address=address,bytes=size,stream_offset=at,sha256=sha(seen)));at+=size
        actual['physical']=pages
        return actual,receipts
    def visit(entry,transaction,code,expected,events):
        nonlocal at,ordinal
        start=at;assert at+record_bytes<=len(trace),('missing native return',ordinal)
        words=struct.unpack_from('<32Q',trace,at);assert trace[at:at+8]==b'DCOOUT01'
        ordinal+=1;site=binding['call_sites'][build.ENTRY_LABELS[entry]]
        assert words[1:10]==(1,record_bytes,transaction,entry,code,ordinal,ordinal,1,1),('native header',ordinal,words)
        debt=240 if 4<=entry<=8 else 16
        assert words[10:16]==(build.TABLES,build.TABLES,binding['stack_top']-debt,binding['stack_top'],site['call_site'],site['return_site'])
        assert words[16]&0x600==0 and words[17]==0
        assert words[18:24]==(build.IMAGE,len(case['image']),build.RAW,build.SYSTEM,build.OWNER,len(case['physical']))
        assert words[24:30]==build.SENTINELS and words[30:]==(sectors,0)
        at+=256;actual,receipts=read_roots(expected,('native',ordinal))
        observations.append(dict(ordinal=ordinal,entry=build.ENTRY_LABELS[entry],transaction=transaction,return_code=code,
                                 stream_offset=start,roots=receipts))
        return actual
    def setup():
        nonlocal at
        assert at+256<=len(trace);words=struct.unpack_from('<32Q',trace,at);assert trace[at:at+8]==b'DCPSET01'
        a=binding['capture_arguments']
        assert words[1:14]==(1,a['descriptor'],a['callback'],a['kernel_stack_top'],a['gdt'],a['capture'],
            0,a['descriptor'],0x0030000800000000,0x47700,0xffff800000000000+a['capture'],0xd01,build.TABLES)
        assert words[14:]==(0,)*18;at+=256
    def captured(kind,index,frame,expected):
        nonlocal at,cap_count,ret_count
        start=at;assert at+capture_bytes<=len(trace),('missing actual capture/return',kind,index)
        words=struct.unpack_from('<32Q',trace,at)
        assert trace[at:at+8]==(b'DCPCAP01' if kind=='entry' else b'DCPRET01')
        if kind=='entry':cap_count+=1
        else:ret_count+=1
        a=binding['capture_arguments']
        assert words[1:7]==(1,capture_bytes,index,index+1,binding['stack_top']-160,binding['stack_top']-224)
        assert words[7]&0x600==0
        assert words[8:16]==(a['descriptor'],0,build.TABLES,binding['stack_top'],8,16,0,len(case['frames']))
        assert words[16:]==(0,)*16
        at+=256;actual_frame=trace[at:at+160];assert actual_frame==frame,('actual captured/restored frame',kind,index)
        at+=160;actual,receipts=read_roots(expected,('capture',kind,index))
        assert actual['raw']==actual_frame
        captures.append(dict(kind=kind,index=index,frame_sha256=sha(actual_frame),stream_offset=start,
                             actual_callback_rsp=words[6],actual_cpl=words[12]&3,roots=receipts))
        return actual
    result=drive(case,visit,captured,setup)
    assert cap_count==len(case['frames'])+1 and ret_count==len(case['frames'])
    span,stimulus=binding['complete_native_text'],binding['stimulus']
    assert at+256<=len(trace);words=struct.unpack_from('<32Q',trace,at);assert trace[at:at+8]==b'DCOEND01'
    assert words[1:18]==(1,ordinal,len(case['frames']),len(case['frames']),len(case['setup']),len(case['image']),
        span['address'],span['bytes'],stimulus['address'],stimulus['bytes'],1,1,0,binding['stack'],binding['stack_top'],0,cap_count)
    assert words[18:]==(0,)*14;at+=256
    device_raw=trace[at:at+256];assert len(device_raw)==256
    device=dict(zip(build.block.CONTEXT_FIELDS,struct.unpack('<32Q',device_raw),strict=True))
    controlled=dict(magic=int.from_bytes(b'VBLK0003','little'),phase=1,pci_target=0x80002000,guest_features=32,
        queue_size=1024,queue_pfn=1024,capacity_sectors=sectors,avail_idx=sectors,last_used_idx=sectors,
        request_sector=sectors-1,request_op=1,submissions=sectors,completions=sectors,last_used_head=0,
        last_used_len=513,last_status_byte=0,last_result=1,device_status=7,pci_identity=0x10011af4,failure_code=0)
    assert {k:device[k] for k in controlled}==controlled
    assert device['polls']>=sectors and device['last_isr'] in (0,1);at+=256
    image=trace[at:at+len(case['image'])+64]
    assert image==b'\xc5'*32+case['image']+b'\xc5'*32;at+=len(image)
    parsed=build.elf(linked)
    for section in (span,stimulus):
        actual=trace[at:at+section['bytes']]
        assert len(actual)==section['bytes'] and sha(actual)==section['sha256']
        assert actual==build.block.section_bytes_at(parsed,section['address'],section['bytes']);at+=len(actual)
    assert trace[at:]==b'\xc7'*64
    observed_roots=ordinal+cap_count+ret_count
    return dict(result,native_returns=ordinal,native_snapshot_calls=1,native_sector_reads=sectors,
        actual_cpl3_capture_entries=cap_count,actual_cpl3_user_returns=ret_count,actual_initial_native_iret_calls=1,
        full_root_bytes_compared=observed_roots*root_bytes,captured_frame_bytes_compared=(cap_count+ret_count)*160,
        raw_frame_bytes_compared=observed_roots*160,system_bytes_compared=observed_roots*122880,
        owner_bytes_compared=observed_roots*1336192,physical_page_bytes_compared=observed_roots*len(case['physical'])*4096,
        page_table_bytes_checked=observed_roots*24576,full_image_bytes_compared=len(case['image']),
        loaded_native_text_bytes_compared=span['bytes'],stimulus_bytes_compared=stimulus['bytes'],
        cpl3_entry_qualified=True,raw_frames_supplied_by_supervisor=False,user_return_registers_observed=True,
        internal_provider_counts_instrumented=False,injected_provider_controls_executed=0,faults=0,stopped_action=0,
        retained_observations_consumed=True,observations=observations,captures=captures,device_context=device,
        controlled_device_fields=sorted(controlled),default_runtime_integrated=False)
