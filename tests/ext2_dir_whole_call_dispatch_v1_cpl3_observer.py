#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Single-dispatch CPL3 trace reader; no fabricated intermediate observations.

The retained independent transition oracle calculates internal stage effects
but the new trace exposes only one actual native dispatcher return per public
request. Complete context, owner, page and architectural comparisons stay
strict; predicted probe/replay counts are explicitly not observed counts.
"""
from __future__ import annotations
from collections import Counter
import struct,sys
if not __debug__ or sys.flags.optimize:raise SystemExit('CPL3 observations require assertions')
import ext2_dir_whole_call_dispatch_v1_cpl3_build as build
import ext2_dir_whole_call_dispatch_v1_cpl3_transport as transport
import ext2_dir_whole_call_cpl3_observer as original
MASK,sha=build.MASK,build.sha

def cases():return original.cases()

def drive(case,visit,capture,setup):
    actual_counts=Counter();modeled_counts=Counter()
    phase=None;current_index=None;probes=0
    def observed(entry,index,code,expected,events):
        nonlocal phase,current_index,probes
        if entry in (0,1,2,3,9):
            actual_counts[transport.ENTRY_LABELS[entry]]+=1
            return visit(entry,index,code,expected,events)
        modeled_counts[original.build.ENTRY_LABELS[entry]]+=1
        # Independently enforce the precise public dispatcher order and original
        # 1,024 probe budget on the reference model. These steps are not trace events.
        if entry==4:
            assert phase is None and code==1
            current_index=index;probes=0;phase='probe'
        else:
            assert index==current_index
            if entry==5:
                assert phase=='probe' and code in (0,1)
                probes+=1;assert probes<=1024;phase='copy'
            elif entry==6:
                assert phase=='copy' and code in (0,2)
                phase=None if code==0 else 'replay'
            elif entry==7:
                assert phase=='replay' and code==0;phase='finalize'
            elif entry==8:
                assert phase=='finalize' and code in (0,1)
                phase=None if code==0 else 'probe'
            else:raise AssertionError('unexpected independent stage')
        if entry in (6,8) and code==0:
            assert phase is None
            actual_counts['dispatch']+=1
            # The sole observation must equal the independently predicted final
            # whole context and owner/pages, not synthetic nested receipts.
            result=visit(4,index,0,expected,events)
            current_index=None
            return result
        return expected
    report=original.drive(case,observed,capture,setup)
    assert phase is None and current_index is None
    assert actual_counts['dispatch']==len(case['frames'])
    report['modeled_internal_stage_counts']=dict(modeled_counts)
    report['entries']=dict(actual_counts)
    for row in report['transactions']:
        row['modeled_probe_steps']=row.pop('probe_entries')
        row['modeled_replay_steps']=row.pop('replay_entries')
        assert not row['actual_internal_provider_calls_instrumented']
    report.update(single_dispatch_return_per_public_request=True,
        intermediate_stage_observations_claimed=False,
        internal_provider_counts_instrumented=False)
    return report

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
            if name=='context':
                wanted=transport.context_bytes(expected);actual.update(transport.split_context(seen,expected))
            elif name=='owner':
                wanted=b'\x5a'*32+expected['owner']+b'\x5a'*32;actual[name]=seen[32:-32]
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
        words=struct.unpack_from('<32Q',trace,at);assert trace[at:at+8]==b'DCOOUT02'
        ordinal+=1;site=binding['call_sites'][transport.ENTRY_LABELS[entry]]
        assert words[1:10]==(2,record_bytes,transaction,entry,code,ordinal,ordinal,1,1),('native header',ordinal,words)
        debt=240 if entry==4 else 16
        assert words[10:16]==(build.TABLES,build.TABLES,binding['stack_top']-debt,binding['stack_top'],site['call_site'],site['return_site'])
        assert words[16]&0x600==0 and words[17]==0
        assert words[18:24]==(build.IMAGE,len(case['image']),build.RAW,build.SYSTEM,build.OWNER,len(case['physical']))
        assert words[24:30]==build.SENTINELS and words[30:]==(sectors,0)
        at+=256;actual,receipts=read_roots(expected,('native',ordinal))
        observations.append(dict(ordinal=ordinal,entry=transport.ENTRY_LABELS[entry],transaction=transaction,return_code=code,
                                 stream_offset=start,roots=receipts))
        return actual
    def setup():
        nonlocal at
        assert at+256<=len(trace);words=struct.unpack_from('<32Q',trace,at);assert trace[at:at+8]==b'DCPSET02'
        a=binding['capture_arguments']
        assert words[1:14]==(2,a['descriptor'],a['callback'],a['kernel_stack_top'],a['gdt'],a['capture'],
            0,a['descriptor'],0x0030000800000000,0x47700,0xffff800000000000+a['capture'],0xd01,build.TABLES)
        assert words[14:]==(0,)*18;at+=256
    def captured(kind,index,frame,expected):
        nonlocal at,cap_count,ret_count
        start=at;assert at+capture_bytes<=len(trace),('missing actual capture/return',kind,index)
        words=struct.unpack_from('<32Q',trace,at)
        assert trace[at:at+8]==(b'DCPCAP02' if kind=='entry' else b'DCPRET02')
        if kind=='entry':cap_count+=1
        else:ret_count+=1
        a=binding['capture_arguments']
        assert words[1:7]==(2,capture_bytes,index,index+1,binding['stack_top']-160,binding['stack_top']-224)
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
    assert at+256<=len(trace);words=struct.unpack_from('<32Q',trace,at);assert trace[at:at+8]==b'DCOEND02'
    assert words[1:18]==(2,ordinal,len(case['frames']),len(case['frames']),len(case['setup']),len(case['image']),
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
