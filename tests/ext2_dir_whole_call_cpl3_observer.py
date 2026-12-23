#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Replay actual CPL3 whole-call directory traces against independent models.

The flat-directory oracle predicts public records and filesystem cookies. The
independent transition model predicts each internal buffer update. Every native
return and capture event is checked across all roots before its observed bytes
feed the next transition. This reader executes no native subject or guest.
"""
from __future__ import annotations
from collections import Counter
import struct,sys
if not __debug__ or sys.flags.optimize:raise SystemExit('CPL3 observations require assertions')
import ext2_dir_whole_call_cpl3_build as build
import ext2_dir_whole_call_cpl3_cases as case_model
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
    return case_model.cases(build)


def drive(case, visit, capture, setup):
    """Consume original observations in architectural and internal stage order."""
    current = dict(raw=case['raw'], system=case['system'], owner=case['owner'],
                   physical=dict(case['physical']))
    counts, transactions, walked = Counter(), [], []

    def step(entry, index, code, expected, events=()):
        counts[build.ENTRY_LABELS[entry]] += 1
        actual = visit(entry, index, code, expected, events)
        assert set(actual) == {'raw', 'system', 'owner', 'physical'}
        assert tuple(len(actual[k]) for k in ('raw', 'system', 'owner')) == (160, 122880, 1336192)
        assert set(actual['physical']) == set(expected['physical'])
        return actual

    current = step(0, MASK, 0, current)
    for entry, nr, descriptor, argument, count in case['setup']:
        before = fd.request(current['owner'], nr, descriptor, argument, count)
        code, owner, stage = fd.oracle(build.fd_guest.ENTRIES[entry], case['image'], before,
            current['system'][reference.STAGE:reference.STAGE+4096],
            linear_return=len(case['payload']), linear_payload=case['payload'])
        assert code < 1 << 63
        system = bytearray(current['system'])
        system[reference.STAGE:reference.STAGE+4096] = stage
        current = step(entry+1, MASK, code, dict(current, owner=owner, system=bytes(system)))
    current = step(9, MASK, 0, current)
    setup()
    current = dict(current, physical=build.user_entry_stack(current['physical'], case))

    for index, frame in enumerate(case['frames']):
        before_pages = dict(current['physical'])
        current = dict(current, raw=frame)
        current = capture('entry', index, frame, current)
        action, raw, system, owner = reference.begin(frame, current['system'], current['owner'])
        assert action == reference.NEED_PROBE
        current = step(4, index, action, dict(current, raw=raw, system=system, owner=owner))
        events, probes, replays = [], 0, 0
        for stage_index in range(100000):
            if action not in (reference.NEED_PROBE, reference.NEED_REPLAY):
                break
            probing = action == reference.NEED_PROBE
            provider = enumeration.probe if probing else enumeration.replay
            entry, copy_entry = (5, 6) if probing else (7, 8)
            probes += int(probing)
            replays += int(not probing)
            code, owner, system = provider(case['image'], current['owner'], current['system'],
                linear_return=len(case['payload']), linear_payload=case['payload'])
            assert code in (0, 1)
            current = step(entry, index, code, dict(current, owner=owner, system=system))
            action, raw, system, owner, pages, observed = reference.copy(
                current['raw'], current['system'], current['owner'], current['physical'])
            assert action in (reference.COMPLETE, reference.NEED_PROBE, reference.NEED_REPLAY)
            current = step(copy_entry, index, action,
                dict(raw=raw, system=system, owner=owner, physical=pages), observed)
            events.extend(observed)
            if action in (reference.NEED_PROBE, reference.NEED_REPLAY):
                assert current['raw'] == frame, 'intermediate architectural result publication'
                assert not any(event.get('field') == 'final_d_off' for event in observed)
        else:
            raise AssertionError('whole-call progress bound exhausted')
        assert action == reference.COMPLETE
        assert not any(event.get('injected_control') for event in events)
        transaction, records = case_model.transaction_check(
            case, index, frame, before_pages, current, events)
        transaction.update(probe_entries=probes, replay_entries=replays,
            actual_internal_provider_calls_instrumented=False,
            one_user_call_across_internal_batches=True)
        transactions.append(transaction)
        walked.extend(records)
        current = capture('return', index, current['raw'], current)
        # The next capture observes the actual user-mode register stores. They
        # include the complete restored frame and the flags-stack residue.
        current = dict(current, physical=build.verify_user_observation_bytes(
            current['physical'], current['raw'], index, case))

    current = dict(current, raw=case['finish_frame'])
    current = capture('entry', len(case['frames']), case['finish_frame'], current)
    assert walked == case['expected_records'] == fd.coordinator.live_records(case['image'], case['payload'])
    assert transactions[-1]['cursor'] == len(case['payload']), ('incomplete selected walk', case['name'])
    return dict(entries=dict(counts), transactions=transactions,
        complete_directory_walk=True, complete_selected_directory_walk=True,
        directory_record_count=len(walked), expected_capture_entries=len(case['frames'])+1,
        expected_user_returns=len(case['frames']),
        final_raw_sha256=sha(current['raw']), final_system_sha256=sha(current['system']),
        final_owner_sha256=sha(current['owner']),
        final_physical={hex(page):sha(raw) for page,raw in current['physical'].items()},
        retained_states_consumed=True, original_raw_count_preserved=True,
        internal_budget_bound_separately=True,
        large_count_single_call_equivalence=case['large_count_single_call_equivalence'],
        one_publication_per_user_call=True,
        whole_call_crossed_record_batches=any(t['continued_batches'] > 0 for t in transactions),
        returned_more_than_4096_bytes=any(4096 < t['return_code'] < 1 << 63 for t in transactions),
        scope='One actual CPL3 request across private stages under exclusive stable ownership')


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
