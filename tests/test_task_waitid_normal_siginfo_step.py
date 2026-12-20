#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Owned three-buffer waitid composition histories, provider witnesses, and saved replay."""
from __future__ import annotations
import argparse, ast, ctypes as C, gzip, hashlib, json, os, struct, sys, traceback
from collections import Counter
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('Waitid composition host qualification requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import task_waitid_normal_siginfo_step_build_support as native
sha,identity=native.sha,native.identity
MASK=(1<<64)-1
MAGIC=0x3130304c54414948
READY=int.from_bytes(b'HIAWID01','little')
WNOWAIT=0x01000000
SIZES=(96,128,1088)
GUARD=64
TAIL=32
FIELDS=(0,4,8,16,20,24)
SCHEMA='heptakernel.task-waitid-normal-siginfo-step-host.v1'
PREPARED='heptakernel.task-waitid-normal-siginfo-step-prepared.v1'
CONTROL_SCHEMA='heptakernel.task-waitid-normal-siginfo-step-controlled-graph.v1'
PROVIDER_VARIANTS=('formatter-version-two','formatter-high-status','normal-high-status')
CONTROL_ROWS=(
    ('request-shape-95','caller','  start_request_wanted:usize = const() {"value":96}',
        '  start_request_wanted:usize = const() {"value":95}','witness-event'),
    ('ledger-shape-127','caller','  start_ledger_wanted:usize = const() {"value":128}',
        '  start_ledger_wanted:usize = const() {"value":127}','witness-event'),
    ('work-shape-1087','caller','  start_work_wanted:usize = const() {"value":1088}',
        '  start_work_wanted:usize = const() {"value":1087}','witness-event'),
    ('uid-ceiling-too-wide','caller','  header_uid_max:u64 = const() {"value":4294967295}',
        '  header_uid_max:u64 = const() {"value":4294967296}','witness-invalid-uid'),
    ('ignore-tail-reserved','caller','  header_reserved0_ok:bool = compare.eq(header_reserved0,header_zero)',
        '  header_reserved0_ok:bool = compare.eq(header_zero,header_zero)','witness-reserved'),
    ('ignore-normal-status','caller','  normal_ok:bool = compare.eq(normal_status,normal_zero)',
        '  normal_ok:bool = compare.eq(normal_zero,normal_zero)','witness-normal-version'),
    ('ignore-formatter-status','caller','  format_ok:bool = compare.eq(format_status,format_zero)',
        '  format_ok:bool = compare.eq(format_zero,format_zero)','witness-block'),
    ('uid-from-version','caller','  stage_uid_at:u64 = const() {"value":72}',
        '  stage_uid_at:u64 = const() {"value":64}','witness-event'),
    ('ready-from-version','caller','  publish_ready_source_at:usize = const() {"value":384}',
        '  publish_ready_source_at:usize = const() {"value":392}','witness-event'),
    ('ledger-from-result','caller','  publish_ledger_at:usize = const() {"value":256}',
        '  publish_ledger_at:usize = const() {"value":384}','witness-event'),
    ('status-from-uid','caller','  publish_status_source_at:usize = const() {"value":984}',
        '  publish_status_source_at:usize = const() {"value":980}','witness-event'),
    ('formatter-version-two','formatter','  context_one:u64 = const() {"value":1}',
        '  context_one:u64 = const() {"value":2}',None),
    ('formatter-high-status','formatter','  publish_success:u64 = const() {"value":0}',
        '  publish_success:u64 = const() {"value":4294967296}',None),
    ('normal-high-status','normal','  publish_success:u64 = const() {"value":0}',
        '  publish_success:u64 = const() {"value":4294967296}',None))

def word(raw,at):return struct.unpack_from('<Q',raw,at)[0]
def words(*values):return struct.pack('<'+'Q'*len(values),*(int(value)&MASK for value in values))
def changed(raw,at,value):
    answer=bytearray(raw);struct.pack_into('<Q',answer,at,value&MASK);return bytes(answer)
def pattern(seed,name,size):
    assert len(seed)==32 and size>=0
    return hashlib.shake_256(seed+name.encode('utf-8')).digest(size)

def canonical(raw):
    """Independent scalar ledger predicate, with no component outputs as inputs."""
    if len(raw)!=128:return False
    magic,version,epoch,parent,parent_inc,parent_tgid,child,child_inc,child_parent,child_parent_inc,state,status,event,consumed,child_tgid,kind=struct.unpack('<16Q',raw)
    if not(magic==MAGIC and version==1 and epoch>0 and 1<=parent<=0x7fffffff
            and parent_inc>0 and parent_tgid==parent and state<=3):return False
    if state==0:return raw[48:]==bytes(80)
    if not(1<=child<=0x7fffffff and child!=parent and child_inc>0 and child_parent==parent
            and child_parent_inc==parent_inc and child_tgid==child):return False
    if state==1:return (status,event,consumed,kind)==(0,0,0,0)
    if status&~0xff00 or not(0<event<=epoch) or kind not in (60,231):return False
    return consumed==0 if state==2 else event<consumed<=epoch

def ledger(state=2,*,epoch=10,code=255,kind=60,child=29,event=None):
    assert state in range(4)
    row=[MAGIC,1,epoch,17,0x100000001,17,0,0,0,0,0,0,0,0,0,0]
    if state:row[6:11]=[child,0x8000000000000001,17,0x100000001,state];row[14]=child
    if state>=2:
        row[11]=code<<8;row[12]=epoch-1 if event is None else event
        row[13]=epoch if state==3 else 0;row[15]=kind
    raw=words(*row);assert canonical(raw);return raw

def request(live,*,which=0,upid=0,options=4,version=1,epoch=None,parent=None,
        incarnation=None,reserved=0,composition_version=1,uid=0xffffffff,reserved0=0,reserved1=0):
    return words(which,upid,options,version,word(live,16) if epoch is None else epoch,
        word(live,24) if parent is None else parent,word(live,32) if incarnation is None else incarnation,
        reserved,composition_version,uid,reserved0,reserved1)

def normal_prediction(raw,live):
    """Independent normal-step model; returns status, staged ledger, and fresh result or None."""
    which,upid,options,version,epoch,parent,incarnation,reserved=struct.unpack('<8Q',raw)
    if version!=1 or reserved:return (-22)&MASK,live,None,'normal-header'
    which&=0xffffffff;upid&=0xffffffff;options&=0xffffffff
    allowed=(1<<0)|(1<<1)|(1<<2)|(1<<3)|(1<<24)|(1<<29)|(1<<30)|(1<<31)
    if options&~allowed or not options&14:return (-22)&MASK,live,None,'scalar-options'
    if which not in (0,1,2,3):return (-22)&MASK,live,None,'scalar-selector'
    signed_pid=upid if upid<1<<31 else upid-(1<<32)
    if (which==1 and signed_pid<=0) or (which in (2,3) and signed_pid<0):
        return (-22)&MASK,live,None,'scalar-pid'
    if which not in (0,1) or options not in (4,5,WNOWAIT|4,WNOWAIT|5):
        return (-95)&MASK,live,None,'normal-profile'
    if not canonical(live):return (-5)&MASK,live,None,'ledger'
    if (epoch,parent,incarnation)!=tuple(word(live,at) for at in (16,24,32)):
        return (-11)&MASK,live,None,'authority'
    state=word(live,80);observing=bool(options&WNOWAIT)
    if state in (0,3) or (which==1 and upid!=word(live,48)):disposition=2
    elif state==2:disposition=3
    else:disposition=1 if options&1 else 0
    event=disposition==3;consumed=event and not observing
    if consumed and epoch==MASK:return (-75)&MASK,live,None,'consume-headroom'
    next_live=live
    if consumed:
        for at,value in ((104,epoch+1),(80,3),(16,epoch+1)):next_live=changed(next_live,at,value)
    encoded=word(live,88) if event else 0
    public=words(READY,1,128,disposition,disposition!=0,-10 if disposition==2 else 0,
        event,1 if event else 0,word(live,48) if event else 0,encoded>>8,encoded,
        consumed,observing,word(next_live,16),word(live,96) if event else 0,0)
    return 0,next_live,public,None

def format_prediction(normal_result,uid,old_siginfo):
    """Format a model-produced completed result; no native result participates in this oracle."""
    assert len(normal_result)==len(old_siginfo)==128 and 0<=uid<=0xffffffff
    if word(normal_result,24)==0:return (-11)&MASK,old_siginfo
    event=word(normal_result,24)==3
    values=(17,0,1,word(normal_result,64),uid,word(normal_result,72)) if event else (0,)*6
    out=bytearray(old_siginfo)
    for at,value in zip(FIELDS,values,strict=True):struct.pack_into('<I',out,at,value)
    return 0,bytes(out)

def prediction(before,lengths,provider_variant=None):
    assert len(before)==len(lengths)==3 and provider_variant in (None,)+PROVIDER_VARIANTS
    assert all(isinstance(length,int) and 0<=length<=len(raw) and len(raw)>=size
        for raw,size,length in zip(before,SIZES,lengths,strict=True))
    info=dict(staged=False,normal_status=None,formatter_status=None,disposition=None,
        private_consumed=False,live_consumed=False,observation_only=False,provider_variant=provider_variant)
    if tuple(lengths)!=SIZES:return (-22)&MASK,tuple(before),dict(info,refusal_stage='shape')
    raw,live,work=(value[:size] for value,size in zip(before,SIZES,strict=True))
    version,uid,reserved0,reserved1=struct.unpack('<4Q',raw[64:])
    if version!=1 or uid>0xffffffff or reserved0 or reserved1:
        return (-22)&MASK,tuple(before),dict(info,refusal_stage='composition-tail')
    status,next_live,public,reason=normal_prediction(raw[:64],live)
    new=bytearray(before[2]);new[256:384]=next_live;new[960:1088]=work[128:256]
    if public is not None:new[384:512]=public
    if provider_variant=='normal-high-status' and status==0:status=1<<32
    new[928:960]=words(1,status,uid,0)
    info.update(staged=True,normal_status=str(status),private_consumed=next_live!=live)
    if public is not None:
        info.update(disposition=word(public,24),observation_only=bool(word(public,96)))
    if status:
        return status,(before[0],before[1],bytes(new)),dict(info,refusal_stage=reason or 'normal-provider-return')
    assert public is not None
    if provider_variant=='formatter-version-two':formatted_status,formatted=(-22)&MASK,work[128:256]
    else:
        formatted_status,formatted=format_prediction(public,uid,work[128:256])
        if provider_variant=='formatter-high-status' and formatted_status==0:formatted_status=1<<32
    new[960:1088]=formatted;info['formatter_status']=str(formatted_status)
    if formatted_status:
        return formatted_status,(before[0],before[1],bytes(new)),dict(info,refusal_stage='formatter')
    new[:128]=public;new[128:256]=formatted;info['live_consumed']=next_live!=live
    return 0,(before[0],next_live+before[1][128:],bytes(new)),dict(info,refusal_stage=None)

def protected_payloads(values,info):
    if not info['staged']:return tuple(values)
    return values[0],values[1],values[2][:256],values[2][1088:]

def protocol_payloads(values,info):
    """Fixed private protocol witnesses, separate from the public preservation contract."""
    if not info['staged']:return ()
    return values[2][256:512],values[2][928:1088]

def rejection_reasons(actual,after,expected,expected_after,info):
    reasons=[]
    if actual!=expected:reasons.append('full_u64_status')
    if protected_payloads(after,info)!=protected_payloads(expected_after,info):reasons.append('protected_bytes')
    if protocol_payloads(after,info)!=protocol_payloads(expected_after,info):reasons.append('private_protocol_witness')
    return reasons

def assert_before(actual,case):
    assert len(actual)==3
    for index,(got,wanted) in enumerate(zip(actual,case['before'],strict=True)):
        assert len(got)==len(wanted)
        if index==2 and index in case['reuse']:
            assert got[:256]==wanted[:256] and got[1088:]==wanted[1088:]
        else:assert got==wanted

def campaign(seed):
    rows=[];by_name={}
    def add(name,raw,live,*,group='baseline',lengths=SIZES,work=None,previous=None,
            variant=None,negative_control=False):
        assert name not in by_name and len(raw)==96 and len(live)==128
        reuse={};refresh=[]
        if previous is not None:
            prior=by_name[previous];before=list(prior['expected_after'])
            assert tuple(lengths)==SIZES and before[1][:128]==live and work is None
            reuse={index:(previous,index) for index in range(3)}
            if before[0][:96]!=raw:refresh=[0];before[0]=raw+before[0][96:]
        else:
            if work is None:
                work=pattern(seed,name+'/work',1088)
                if len(rows)%2==0:work=changed(changed(work,0,READY),384,READY)
            assert len(work)==1088
            before=[value+pattern(seed,name+f'/tail-{index}',max(size,length)+TAIL-size)
                for index,(value,size,length) in enumerate(zip((raw,live,work),SIZES,lengths,strict=True))]
        provider=variant if variant in PROVIDER_VARIANTS else None
        expected,after,info=prediction(tuple(before),tuple(lengths),provider)
        row=dict(name=name,group=group,before=tuple(before),lengths=tuple(lengths),
            expected_result=expected,expected_after=after,model=info,reuse=reuse,
            refresh=refresh,variant=variant,negative_control=negative_control)
        rows.append(row);by_name[name]=row;return row
    base=ledger();raw=request(base)
    add('witness-event',raw,base,group='witness')
    add('witness-invalid-uid',changed(raw,72,1<<32),base,group='witness')
    add('witness-reserved',changed(raw,80,1),base,group='witness')
    add('witness-normal-version',changed(raw,24,2),base,group='witness')
    running=ledger(1);add('witness-block',request(running),running,group='witness')
    for epoch in (2,10,MASK-1,MASK):
        for state in range(4):
            for code in (0,255):
                for selector in ('all','match','miss'):
                    for options in (4,5,WNOWAIT|4,WNOWAIT|5):
                        kind=60 if code==0 else 231
                        live=ledger(state,epoch=epoch,code=code,kind=kind)
                        which=0 if selector=='all' else 1;pid=29 if selector=='match' else 31
                        add(f'matrix-{epoch}-{state}-{code}-{selector}-{options}',
                            request(live,which=which,upid=pid,options=options,uid=0 if code==0 else 0xffffffff),
                            live,group='matrix')
    for kind in (60,231):
        for code in range(256):
            live=ledger(code=code,kind=kind);uid=(0,1,0x80000000,0xffffffff)[code%4]
            add(f'exit-{kind}-{code}',request(live,uid=uid,options=4|(WNOWAIT if code&1 else 0)),live,group='exit_bytes')
    for index,size in enumerate(SIZES):
        for wrong in (0,1,size-1,size+1,size+17):
            lengths=list(SIZES);lengths[index]=wrong
            add(f'shape-{index}-{wrong}',raw,base,lengths=tuple(lengths),group='shapes')
    for at in (64,80,88):
        for value in (0,1,2,1<<32,1<<63,MASK):
            if value==(1 if at==64 else 0):continue
            add(f'tail-{at}-{value}',changed(raw,at,value),base,group='composition_tail')
    for uid in (0,1,0x7fffffff,0x80000000,0xfffffffe,0xffffffff):
        add(f'uid-valid-{uid}',changed(raw,72,uid),base,group='uid')
    for bit in range(32,64):
        for low in (0,0xffffffff):
            add(f'uid-high-{bit}-{low}',changed(raw,72,(1<<bit)|low),base,group='uid')
    for at in (24,32,40,48,56):
        for value in (0,1,2,1<<32,1<<63,MASK):
            add(f'normal-field-{at}-{value}',changed(raw,at,value),base,group='normal_fields')
    flags=(1,2,4,8,WNOWAIT,0x20000000,0x40000000,0x80000000)
    for mask in range(256):
        options=sum(value for index,value in enumerate(flags) if mask&(1<<index))
        add(f'flags-{mask}',request(base,options=options),base,group='scalar_options')
    for bit in range(32):
        if (1<<bit) not in flags:
            add(f'illegal-flag-{bit}',request(base,options=4|(1<<bit)),base,group='scalar_options')
    for field in range(3):
        for high in (1,0x80000000,0xffffffff):
            for which in (0,1):
                for options in (4,WNOWAIT|4):
                    q=request(base,which=which,upid=29,options=options)
                    add(f'low32-{field}-{high}-{which}-{options}',
                        changed(q,8*field,word(q,8*field)|(high<<32)),base,group='scalar_low32')
    for which in (0,1,2,3,4,0x7fffffff,0x80000000,0xffffffff):
        for pid in (0,1,0x7fffffff,0x80000000,0xffffffff,1<<32,(1<<32)+1,MASK):
            add(f'selector-{which}-{pid}',request(base,which=which,upid=pid),base,group='scalar_selectors')
    for root,value in enumerate((raw,base)):
        for at in range(len(value)):
            mutation=bytearray(value);mutation[at]^=1 if at%2 else 128
            add(f'byte-{root}-{at}',bytes(mutation) if root==0 else raw,
                bytes(mutation) if root==1 else base,group='byte_mutations')
    bad=changed(base,0,0)
    for name,q,live in (
        ('tail-before-normal',changed(changed(raw,64,2),24,2),bad),
        ('uid-before-normal',changed(changed(raw,72,1<<32),24,2),bad),
        ('normal-before-scalar',request(base,version=2,options=0),bad),
        ('scalar-before-profile',request(base,which=2,options=4|16),bad),
        ('profile-before-ledger',request(base,which=2),bad),
        ('ledger-before-epoch',request(base,epoch=9),bad)):
        add('priority-'+name,q,live,group='priorities')
    for epoch in (10,MASK-1,MASK):
        for uid in (0,0x80000000,0xffffffff):
            for code in (0,255):
                prefix=f'history-{epoch}-{uid}-{code}';live=ledger(epoch=epoch,code=code)
                peek=request(live,uid=uid,options=WNOWAIT|4);take=request(live,uid=uid)
                a=add(prefix+'-observe',peek,live,group='history')
                b=add(prefix+'-observe-again',peek,live,previous=a['name'],group='history')
                c=add(prefix+'-consume',take,live,previous=b['name'],group='history')
                current=c['expected_after'][1][:128]
                d=add(prefix+'-old-request',take,current,previous=c['name'],group='history')
                e=add(prefix+'-fresh-observe',request(current,uid=uid,options=WNOWAIT|4),current,
                    previous=d['name'],group='history')
                f=add(prefix+'-fresh-consume',request(current,uid=uid),current,previous=e['name'],group='history')
                add(prefix+'-old-observe',peek,current,previous=f['name'],group='history')
    for variant in PROVIDER_VARIANTS:
        for uid in (0,0xffffffff):
            for code in (0,255):
                prefix=f'provider-{variant}-{uid}-{code}';live=ledger(code=code)
                q=request(live,uid=uid)
                a=add(prefix+'-private-consume-refuse',q,live,variant=variant,group='provider_witness')
                assert a['expected_result']!=0 and a['model']['private_consumed'] and not a['model']['live_consumed']
                b=add(prefix+'-original-retry',q,live,previous=a['name'],group='provider_retry')
                assert b['expected_result']==0 and b['model']['live_consumed']
                current=b['expected_after'][1][:128]
                c=add(prefix+'-stale',q,current,previous=b['name'],group='provider_retry')
                assert c['expected_result']==((-11)&MASK)
                d=add(prefix+'-fresh-echild',request(current,uid=uid),current,previous=c['name'],group='provider_retry')
                assert d['expected_result']==0 and d['model']['disposition']==2
    for name,role,old,new,witness in CONTROL_ROWS:
        if name in PROVIDER_VARIANTS:continue
        source=by_name[witness]
        add('control-'+name,source['before'][0][:96],source['before'][1][:128],
            work=source['before'][2][:1088],lengths=source['lengths'],variant=name,
            negative_control=True,group='caller_controls')
    assert len(rows)==len(by_name) and len({row[0] for row in CONTROL_ROWS})==14
    return rows

def inventory(rows):
    return [dict(name=row['name'],group=row['group'],lengths=list(row['lengths']),
        allocation_bytes=list(map(len,row['before'])),before_sha256=list(map(sha,row['before'])),
        expected_u64=str(row['expected_result']),model=row['model'],
        expected_protected_after_sha256=list(map(sha,protected_payloads(row['expected_after'],row['model']))),
        expected_private_protocol_sha256=list(map(sha,protocol_payloads(row['expected_after'],row['model']))),
        reuse={str(k):list(v) for k,v in row['reuse'].items()},request_refresh_slots=row['refresh'],
        private_before_unconstrained_actual_reuse=2 in row['reuse'],variant=row['variant'],
        negative_control=row['negative_control']) for row in rows]

def planned_metrics(rows):
    return dict(planned_entries=len(rows),groups=dict(sorted(Counter(row['group'] for row in rows).items())),
        planned_baseline_entries=sum(row['variant'] is None for row in rows),
        planned_provider_witness_entries=sum(row['variant'] in PROVIDER_VARIANTS for row in rows),
        planned_negative_control_entries=sum(row['negative_control'] for row in rows),
        planned_control_graphs=len(CONTROL_ROWS),planned_control_compiler_invocations=2*len(CONTROL_ROWS),
        planned_reused_roots=sum(len(row['reuse']) for row in rows),
        planned_request_refreshes=sum(len(row['refresh']) for row in rows),
        planned_unique_allocations=3*len(rows)-sum(len(row['reuse']) for row in rows),
        planned_payload_bytes=sum(sum(map(len,row['before'])) for row in rows),
        planned_guard_bytes=len(rows)*6*GUARD,public_bytes=256,private_bytes=832,
        predicted_only=True,actual_execution_counts_from_journal_only=True)

def controlled_source(name):
    matches=[row for row in CONTROL_ROWS if row[0]==name];assert len(matches)==1
    _,role,old,new,_=matches[0]
    module={'caller':native,'normal':native.normal,'formatter':native.formatter}[role]
    raw=module.SOURCE.read_bytes();assert sha(raw)==module.SOURCE_SHA256
    old=old.encode();new=new.encode();assert raw.count(old)==1
    changed_source=raw.replace(old,new,1)
    assert changed_source!=raw and changed_source.endswith(b'end\n') and b'\n\n' not in changed_source
    assert tuple(x.decode() for x in native.re.findall(rb'^fn ([A-Za-z_0-9]+)\(',changed_source,native.re.M))==module.FUNCTIONS
    if role!='formatter':
        assert tuple(x.decode() for x in native.re.findall(rb'^import ([A-Za-z_0-9]+)\(',changed_source,native.re.M))==module.IMPORTS
    else:assert not native.re.search(rb'^import ',changed_source,native.re.M)
    return role,changed_source

def guarded(payloads):return tuple(b'\x69'*GUARD+value+b'\xb7'*GUARD for value in payloads)

def verify_guarded(before,after,sizes):
    assert len(before)==len(after)==len(sizes)==3
    for old,new,size in zip(before,after,sizes,strict=True):
        assert len(old)==len(new)==size+2*GUARD
        assert old[:GUARD]==new[:GUARD]==b'\x69'*GUARD
        assert old[-GUARD:]==new[-GUARD:]==b'\xb7'*GUARD
    return tuple(value[GUARD:-GUARD] for value in after)

def oracle_controls(rows):
    """Direct byte/status perturbations of the exact host predicate; no native calls."""
    good=next(row for row in rows if row['name']=='witness-event')
    refusal=next(row for row in rows if row['name']=='witness-block')
    preflight=next(row for row in rows if row['name']=='witness-invalid-uid')
    checks=[]
    for case in (good,refusal):
        for root,size in ((0,96),(1,128),(2,256)):
            for at in range(size):
                after=list(case['expected_after']);change=bytearray(after[root]);change[at]^=1;after[root]=bytes(change)
                reasons=rejection_reasons(case['expected_result'],after,case['expected_result'],case['expected_after'],case['model'])
                assert 'protected_bytes' in reasons
                checks.append(dict(case=case['name'],root=root,offset=at,reasons=reasons))
        for root in range(3):
            after=list(case['expected_after']);change=bytearray(after[root]);change[-1]^=128;after[root]=bytes(change)
            reasons=rejection_reasons(case['expected_result'],after,case['expected_result'],case['expected_after'],case['model'])
            assert 'protected_bytes' in reasons;checks.append(dict(case=case['name'],root=root,offset=len(change)-1,reasons=reasons))
        for status in (case['expected_result']^(1<<32),case['expected_result']^(1<<63)):
            reasons=rejection_reasons(status,case['expected_after'],case['expected_result'],case['expected_after'],case['model'])
            assert reasons==['full_u64_status'];checks.append(dict(case=case['name'],changed_u64=str(status),reasons=reasons))
    for at in (256,383,384,511,928,935,936,943,944,951,952,959,960,1087):
        after=list(good['expected_after']);change=bytearray(after[2]);change[at]^=1;after[2]=bytes(change)
        reasons=rejection_reasons(0,after,0,good['expected_after'],good['model'])
        assert 'private_protocol_witness' in reasons;checks.append(dict(case=good['name'],root=2,offset=at,reasons=reasons))
    for at in (256,512,927,1087):
        after=list(preflight['expected_after']);change=bytearray(after[2]);change[at]^=1;after[2]=bytes(change)
        reasons=rejection_reasons(preflight['expected_result'],after,preflight['expected_result'],preflight['expected_after'],preflight['model'])
        assert 'protected_bytes' in reasons;checks.append(dict(case=preflight['name'],root=2,offset=at,reasons=reasons))
    guards=[];old=guarded(good['before']);after=guarded(good['expected_after'])
    for root in range(3):
        for at in (0,len(after[root])-1):
            altered=list(after);data=bytearray(altered[root]);data[at]^=1;altered[root]=bytes(data)
            try:verify_guarded(old,altered,list(map(len,good['before'])))
            except AssertionError:pass
            else:raise AssertionError(('guard-control-not-rejected',root,at))
            guards.append(dict(root=root,offset=at,rejected=True))
    permitted=[]
    for at in (512,927):
        after=list(good['expected_after']);change=bytearray(after[2]);change[at]^=1;after[2]=bytes(change)
        assert not rejection_reasons(0,after,0,good['expected_after'],good['model'])
        permitted.append(at)
    return dict(status='PASS',kind='pure-model-comparator-controls',rejected=checks,guard_rejections=guards,
        rejection_count=len(checks)+len(guards),permitted_normal_private_scratch_offsets=permitted,
        compiler_executions=0,native_entries=0)

def source_paths():return native.source_paths()

def write_json(path,value):
    path=Path(path);temporary=path.with_name(path.name+'.tmp')
    with temporary.open('w') as stream:
        stream.write(json.dumps(value,sort_keys=True,indent=2)+'\n');stream.flush();os.fsync(stream.fileno())
    temporary.replace(path)

def artifact_manifest(output):
    output=Path(output)
    return {str(path.relative_to(output)):identity(path) for path in sorted(output.rglob('*'))
        if path.is_file() and path!=output/'report.json'}

def save_inputs(output):
    inputs={str(path.relative_to(ROOT)):identity(path) for path in source_paths()}
    for name,row in inputs.items():
        path=output/'inputs'/name;path.parent.mkdir(parents=True,exist_ok=True)
        raw=(ROOT/name).read_bytes();assert len(raw)==row['bytes'] and sha(raw)==row['sha256'];path.write_bytes(raw)
    return inputs

def verify_inputs(output,inputs):
    assert set(inputs)=={str(path.relative_to(ROOT)) for path in source_paths()}
    ast_rows={}
    reparse={str(Path(__file__).resolve().relative_to(ROOT)),str(Path(native.__file__).resolve().relative_to(ROOT))}
    for name,row in inputs.items():
        assert identity(ROOT/name)==row
        saved=(output/'inputs'/name).read_bytes();current=(ROOT/name).read_bytes()
        assert current==saved and len(saved)==row['bytes'] and sha(saved)==row['sha256']
        if name in reparse:
            parsed=ast.parse(current,filename=str(ROOT/name))
            ast_rows[name]=sha(ast.dump(parsed,include_attributes=False).encode())
    assert set(ast_rows)==reparse
    return dict(actual_source_file_count=len(inputs),freshly_parsed_current_python_sources=ast_rows)

def scope():
    return dict(runtime_qualified=False,default_waitid_qualified=False,default_x32_waitid_qualified=False,
        actual_user_copyout=False,actual_task_or_uid_authentication=False,concurrent_atomicity=False,
        hard_fault_rollback=False,actual_wait_syscalls=0,actual_task_terminations=0,
        direct_provider_entry_calls=0,internal_provider_call_count_measured=False,
        privileged_operations_executed=0,guest_executions=0,full_linux_acceptance='HOLD')

def prepare(output):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    result=dict(schema=PREPARED,status='FAIL',output=str(output),host_qualified=False,
        native_entry_attempts=0,native_entry_returns=0,verified_entries=0,**scope())
    write_json(output/'report.json',result)
    try:
        binding=native.source_binding();inputs=save_inputs(output);sources=verify_inputs(output,inputs)
        seed=hashlib.sha256(b'HeptaKernel normal waitid staged ledger and siginfo histories v1').digest()
        (output/'seed.bin').write_bytes(seed);rows=campaign(seed)
        write_json(output/'case-inventory.json',inventory(rows));controls=oracle_controls(rows)
        write_json(output/'oracle-controls.json',controls)
        source_controls={name:dict(role=controlled_source(name)[0],source_sha256=sha(controlled_source(name)[1]))
            for name,_,_,_,_ in CONTROL_ROWS}
        write_json(output/'planned-controlled-sources.json',source_controls)
        result.update(status='PREPARED',source_binding=binding,source_inputs=inputs,source_check=sources,
            metrics=verify_plan(rows),oracle_control_rejections=controls['rejection_count'],
            model_only=True,compiler_executions=0,native_entries=0,artifacts=artifact_manifest(output))
    except BaseException as error:
        result.update(status='FAIL',error=repr(error),traceback=traceback.format_exc(),artifacts=artifact_manifest(output))
        write_json(output/'report.json',result);raise
    write_json(output/'report.json',result)
    return result

def verify_variant(report,built,native_id):
    assert report['schema']==CONTROL_SCHEMA and report['status']=='COMPILED_CONTROL'
    assert report['base_native_report']==native_id==identity(native_id['path'])
    assert report['source_binding']==built['binding']==native.source_binding()
    assert report['compilers']==built['compilers']
    for row in report['compilers'].values():assert identity(row['path'])==row
    role,source=controlled_source(report['name']);assert report['replaced_role']==role
    rows=report['objects'];assert set(rows)==set(native.ROLES)
    for name in native.ROLES:
        if name!=role:assert rows[name]==built['objects'][name]
    changed_object=rows[role];path=Path(changed_object['path']);output=Path(report['output'])
    assert path.parent==(output/'objects').resolve()
    assert path.with_suffix('.hepta').read_bytes()==source
    assert report['controlled_source']==identity(path.with_suffix('.hepta'))
    assert changed_object['source_sha256']==sha(source)
    assert changed_object['compiler_sha256']==built['compilers']['disjoint']['sha256']
    assert changed_object['empty_PATH_identical_compiles']==2
    raw=path.read_bytes();native.inspect_rows(rows)
    for generation in range(2):
        assert path.with_name(f'{path.stem}.compile-{generation}.stdout').read_bytes()==raw
        assert path.with_name(f'{path.stem}.compile-{generation}.stderr').read_bytes()==b''
    assert set(report['compile_files'])=={p.name for p in path.parent.iterdir() if p.is_file()}
    for record in report['compile_files'].values():assert identity(record['path'])==record
    graph=report['graph'];native.verify_gate(graph,report['gate_files'],rows,output)
    assert report['shared_library']==identity(graph['linked']['path'])
    assert report['shared_library']['sha256']==graph['linked']['shared_sha256']
    assert report['native_text_binding']==native.text_bindings(rows,graph['linked']['path'])
    assert report['stack']==native.measure_stack(graph['linked']['path'])
    assert set(report['stack']['exports'])==set(native.EXPORTS)
    assert report['stack']['required_stack_bytes']<=report['stack']['fixed_stack_bytes']==65536
    assert (report['changed_complete_objects'],report['unchanged_complete_objects'],report['completed_compiler_invocations'])==(1,4,2)
    assert report['component_entry_calls']==0 and report['production_component_qualified'] is False
    assert report['old_report_rebased'] is report['runtime_qualified'] is False
    assert report['full_linux_acceptance']=='HOLD'
    return report

def build_variant(output,name,built,native_id):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    report=dict(schema=CONTROL_SCHEMA,status='FAIL',name=name,output=str(output),
        base_native_report=native_id,source_binding=built['binding'],compilers=built['compilers'],
        component_entry_calls=0,production_component_qualified=False,old_report_rebased=False,
        runtime_qualified=False,full_linux_acceptance='HOLD',completed_compiler_invocations=0)
    write_json(output/'report.json',report)
    try:
        role,source=controlled_source(name);objects=output/'objects';objects.mkdir()
        compiler=Path(built['compilers']['disjoint']['path']);assert identity(compiler)==built['compilers']['disjoint']
        changed_object=native.compile_source(objects,compiler,source,name='controlled-'+role)
        report['completed_compiler_invocations']=2;rows=dict(built['objects']);rows[role]=changed_object
        native.inspect_rows(rows);report.update(objects=rows,replaced_role=role)
        write_json(output/'report.json',report)
        paths=[Path(rows[key]['path']) for key in native.ROLES]
        hashes=[rows[key]['object_sha256'] for key in native.ROLES]
        gate_dir=output/'admission';gate_dir.mkdir()
        core=Path(built['compilers']['core']['path']);assert identity(core)==built['compilers']['core']
        graph=native.unified.admit_and_link(core,gate_dir,paths,exported=native.EXPORT,expected_object_sha256=hashes)
        report.update(status='COMPILED_CONTROL',changed_complete_objects=1,unchanged_complete_objects=4,
            controlled_source=identity(Path(changed_object['path']).with_suffix('.hepta')),
            graph=dict(object_paths=list(map(str,paths)),object_sha256=hashes,**graph),
            shared_library=identity(graph['linked']['path']),
            compile_files={p.name:identity(p) for p in sorted(objects.iterdir()) if p.is_file()},
            gate_files={filename:identity(gate_dir/filename) for filename in ('bundle.bin','gate-output.bin','gate-workspace.bin')},
            native_text_binding=native.text_bindings(rows,graph['linked']['path']),stack=native.measure_stack(graph['linked']['path']))
        verify_variant(report,built,native_id)
    except BaseException as error:
        report.update(status='FAIL',error=repr(error),traceback=traceback.format_exc())
        write_json(output/'report.json',report);raise
    write_json(output/'report.json',report)
    return report

def load_library(path):
    path=Path(path).resolve();raw=path.read_bytes();parsed=native.elf(raw)
    section=parsed['sections']['.text'];library=C.CDLL(str(path))
    function=getattr(library,native.EXPORT)
    function.argtypes=[C.c_void_p,C.c_uint64]*3;function.restype=C.c_uint64
    base=C.cast(function,C.c_void_p).value-parsed['symbols'][native.EXPORT]['value'];exports={}
    for name in native.EXPORTS:
        address=C.cast(getattr(library,name),C.c_void_p).value
        assert address==base+parsed['symbols'][name]['value'];exports[name]=str(address)
    digest=sha(raw)
    def reread():
        assert sha(path.read_bytes())==digest
        assert C.string_at(base+section['address'],section['size'])==section['data']
    reread()
    return library,function,reread,exports

class Root:
    def __init__(self,payload,identifier):
        raw=b'\x69'*GUARD+payload+b'\xb7'*GUARD
        self.owner=C.create_string_buffer(raw,len(raw))
        self.pointer=C.addressof(self.owner)+GUARD;self.identifier=identifier
        self.payload_bytes=len(payload)
    def snapshot(self):return self.owner.raw
    def refresh_request(self,raw):
        assert len(raw)==96 and self.payload_bytes>=96
        C.memmove(self.pointer,raw,96)

def provider_witness(case,actual,before,after):
    variant=case['variant'];assert variant in PROVIDER_VARIANTS
    assert word(before[1],80)==2 and word(before[1],16)<MASK
    assert actual==(((-22)&MASK) if variant=='formatter-version-two' else 1<<32)
    assert after[0]==before[0] and after[1]==before[1] and after[2][:256]==before[2][:256]
    staged=after[2][256:384];epoch=word(before[1],16)
    wanted=before[1][:128]
    for at,value in ((104,epoch+1),(80,3),(16,epoch+1)):wanted=changed(wanted,at,value)
    assert staged==wanted and staged!=before[1][:128]
    assert word(after[2],384)==READY and word(after[2],384+88)==1
    assert word(after[2],384+104)==epoch+1 and word(after[2],384+112)==word(before[1],96)
    status=(1<<32) if variant=='normal-high-status' else 0
    assert after[2][928:960]==words(1,status,word(before[0],72),0)
    if variant in ('formatter-version-two','normal-high-status'):
        assert after[2][960:1088]==before[2][128:256]
    else:
        _,normal_bytes,public,_=normal_prediction(before[0][:64],before[1][:128])
        assert normal_bytes==staged and public==after[2][384:512]
        status,formatted=format_prediction(public,word(before[0],72),before[2][128:256])
        assert status==0 and after[2][960:1088]==formatted
    return dict(name=case['name'],variant=variant,actual_u64=str(actual),private_consumption_proved=True,
        live_ledger_preserved=True,public256_preserved=True,old_epoch=str(epoch),staged_epoch=str(epoch+1),
        event_epoch=str(word(before[1],96)),staged_ledger_sha256=sha(staged),
        raw_private832_sha256=sha(after[2][256:1088]),normal_result_sha256=sha(after[2][384:512]))

def validate_observation(case,actual,before_guarded,after_guarded):
    before=tuple(value[GUARD:-GUARD] for value in before_guarded);assert_before(before,case)
    after=verify_guarded(before_guarded,after_guarded,list(map(len,case['before'])))
    assert isinstance(actual,int) and 0<=actual<=MASK
    assert after[0]==before[0]
    for root,size in enumerate(SIZES):assert after[root][size:]==before[root][size:]
    variant=case['variant'] if case['variant'] in PROVIDER_VARIANTS else None
    expected,expected_after,info=prediction(before,case['lengths'],variant)
    assert expected==case['expected_result'] and info==case['model']
    reasons=rejection_reasons(actual,after,expected,expected_after,info)
    witness=None
    if case['negative_control']:
        assert reasons,(case['name'],'compiled caller defect was not distinguished')
    else:
        assert not reasons,(case['name'],actual,expected,reasons)
        if actual:
            assert after[1]==before[1] and after[2][:256]==before[2][:256]
        if variant is not None:witness=provider_witness(case,actual,before,after)
    return after,dict(rejection_reasons=reasons if case['negative_control'] else [],provider_witness=witness,
        full_u64_return=str(actual),live_consumed=info['live_consumed'] if not case['negative_control'] else False)

def verify_plan(rows):
    metrics=planned_metrics(rows)
    expected=dict(planned_entries=1826,planned_baseline_entries=1803,
        planned_provider_witness_entries=12,planned_negative_control_entries=11,
        planned_control_graphs=14,planned_control_compiler_invocations=28,
        planned_reused_roots=432,planned_request_refreshes=84,planned_unique_allocations=5046)
    for name,value in expected.items():assert metrics[name]==value,(name,metrics[name],value)
    assert metrics['groups']==dict(byte_mutations=224,caller_controls=11,composition_tail=15,
        exit_bytes=512,history=126,matrix=384,normal_fields=30,priorities=6,
        provider_retry=36,provider_witness=12,scalar_low32=36,scalar_options=280,
        scalar_selectors=64,shapes=15,uid=70,witness=5)
    return metrics

def new_history():
    return dict(allocations={},latest={},case_roots={},terminal={},reuses=0,refreshes=0)

def verify_continuity(case,row,history,before,after):
    """Account for all retained allocations and every complete-byte reuse, including scratch."""
    identifiers=row['allocation_ids'];addresses=row['addresses']
    assert len(identifiers)==len(addresses)==3 and len(set(identifiers))==3
    assert set(row['before_request_refresh_guarded_hex'])=={str(i) for i in case['refresh']}
    spans=[]
    for index,(identifier,address,payload) in enumerate(zip(identifiers,addresses,case['before'],strict=True)):
        assert isinstance(address,str) and address==str(int(address))
        pointer=int(address);span=(pointer-GUARD,pointer+len(payload)+GUARD)
        assert 0<span[0]<pointer<span[1]<(1<<64);spans.append(list(span))
        if index in case['reuse']:
            previous,slot=case['reuse'][index]
            assert slot==index and identifier==history['case_roots'][previous][slot]
            assert history['latest'][identifier]==previous
            assert history['allocations'][identifier]==span
            old=history['terminal'][identifier]
            if index in case['refresh']:
                assert index==0 and bytes.fromhex(row['before_request_refresh_guarded_hex'][str(index)])==old
                assert before[index]==old[:GUARD]+payload[:96]+old[GUARD+96:]
                history['refreshes']+=1
            else:assert before[index]==old
            history['reuses']+=1
        else:
            assert index not in case['refresh'] and identifier==case['name']+'/'+str(index)
            assert identifier not in history['allocations']
            assert all(span[1]<=old[0] or old[1]<=span[0] for old in history['allocations'].values())
            history['allocations'][identifier]=span
            assert before[index]==b'\x69'*GUARD+payload+b'\xb7'*GUARD
        history['latest'][identifier]=case['name'];history['terminal'][identifier]=after[index]
    assert row['allocation_ranges']==spans
    ordered=sorted(spans);assert all(a[1]<=b[0] for a,b in zip(ordered,ordered[1:]))
    history['case_roots'][case['name']]=identifiers

def emit_journal(stream,value):
    stream.write(json.dumps(value,sort_keys=True,separators=(',',':'))+'\n')
    stream.flush();os.fsync(stream.fileno())

def record_progress(output,result,counts):
    result.update(native_entry_attempts=counts['attempts'],native_entry_returns=counts['returns'],
        raw_observation_records=counts['raw_records'],verified_entries=counts['verified'],
        baseline_entries=counts['baseline'],provider_witness_entries=counts['provider_witnesses'],
        rejected_caller_control_entries=counts['caller_controls'],entry_source_checks=counts['source_checks'])
    write_json(output/'counters.json',counts);write_json(output/'report.json',result)

def new_counts():
    return dict(attempts=0,returns=0,raw_records=0,verified=0,baseline=0,provider_witnesses=0,
        caller_controls=0,source_checks=0,state='SETUP',last_case=None)

def checked_native(path):
    path=Path(path).resolve();before=identity(path);built=json.loads(path.read_bytes())
    native.verify(built);assert identity(path)==before
    return built,before

def collect_observation_summary(rows,proofs,history):
    metrics=verify_plan(rows);provider=[];controls=[];refusals=consumed=0
    assert len(proofs)==len(rows)
    for case,proof in zip(rows,proofs,strict=True):
        if case['negative_control']:
            assert proof['rejection_reasons']
            controls.append(dict(name=case['variant'],case=case['name'],**proof))
        elif case['variant'] in PROVIDER_VARIANTS:
            assert proof['provider_witness'] is not None;provider.append(proof['provider_witness'])
        else:
            refusals+=int(proof['full_u64_return'])!=0;consumed+=proof['live_consumed']
    assert len(provider)==12 and Counter(item['variant'] for item in provider)==Counter({name:4 for name in PROVIDER_VARIANTS})
    assert len(controls)==11 and {item['name'] for item in controls}=={row[0] for row in CONTROL_ROWS if row[0] not in PROVIDER_VARIANTS}
    assert history['reuses']==metrics['planned_reused_roots']==432
    assert history['refreshes']==metrics['planned_request_refreshes']==84
    assert len(history['allocations'])==metrics['planned_unique_allocations']==5046
    return dict(status='PASS',complete_records=len(rows),baseline_records=1803,
        provider_witness_records=12,negative_caller_control_records=11,
        provider_witnesses=provider,rejected_caller_controls=controls,
        baseline_nonzero_returns_with_live128_public256_preserved=refusals,
        baseline_live_logical_consumptions=consumed,actual_retained_root_reuses=history['reuses'],
        actual_explicit_request_refreshes=history['refreshes'],actual_unique_allocations=len(history['allocations']),
        complete_payload_bytes_archived=metrics['planned_payload_bytes'],
        complete_before_and_after_payload_bytes_archived=2*metrics['planned_payload_bytes'],
        complete_before_and_after_private_bytes_archived=2*len(rows)*832,
        guard_bytes_per_observation_side=metrics['planned_guard_bytes'],
        complete_attempt_return_raw_verified_journal=True,complete_request_ledger_public_private_replay=True,
        private_scratch_is_not_public_ABI=True,saved_replay_compiler_invocations_added=0,
        saved_replay_component_entries_added=0,full_linux_acceptance='HOLD')

def run(output,native_report):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    result=dict(schema=SCHEMA,status='STARTED',output=str(output),host_qualified=False,
        compiled_control_graphs=0,completed_control_compiler_invocations=0,control_reports={},**scope())
    counts=new_counts();record_progress(output,result,counts)
    try:
        built,native_id=checked_native(native_report)
        result.update(native_report=native_id,source_binding=built['binding'],original_graph=built['graph'],
            original_native_text_binding=built['native_text_binding'],original_stack=built['stack'])
        seed=hashlib.sha256(b'HeptaKernel normal waitid staged ledger and siginfo histories v1').digest()
        (output/'seed.bin').write_bytes(seed);rows=campaign(seed);wanted=inventory(rows)
        metrics=verify_plan(rows);write_json(output/'case-inventory.json',wanted)
        controls=oracle_controls(rows);write_json(output/'oracle-controls.json',controls)
        inputs=save_inputs(output);source_check=verify_inputs(output,inputs)
        planned_sources={}
        for name,_,_,_,_ in CONTROL_ROWS:
            role,raw=controlled_source(name);planned_sources[name]=dict(role=role,source_sha256=sha(raw))
        write_json(output/'planned-controlled-sources.json',planned_sources)
        result.update(source_inputs=inputs,source_check=source_check,metrics=metrics,
            oracle_control_rejections=controls['rejection_count'],entry_current_source_AST_reparse_required=True,
            component_graphs_loaded=0)
        record_progress(output,result,counts)
        retained_libraries={None:load_library(built['shared_library']['path'])}
        library_ids={None:built['shared_library']}
        for name,_,_,_,_ in CONTROL_ROWS:
            control_dir=output/'controlled-graphs'/name
            control=build_variant(control_dir,name,built,native_id)
            result['control_reports'][name]=identity(control_dir/'report.json')
            result['compiled_control_graphs']+=1;result['completed_control_compiler_invocations']+=2
            record_progress(output,result,counts)
            retained_libraries[name]=load_library(control['shared_library']['path'])
            library_ids[name]=control['shared_library']
        result['component_graphs_loaded']=len(retained_libraries)
        result['export_addresses']={('original' if name is None else name):loaded[3]
            for name,loaded in retained_libraries.items()}
        assert result['component_graphs_loaded']==15
        record_progress(output,result,counts)
        all_roots={};history=new_history();proofs=[]
        with gzip.open(output/'calls.jsonl.gz','wt',encoding='utf-8',newline='\n') as trace,(output/'attempts.jsonl').open('w') as journal:
            for index,(case,planned) in enumerate(zip(rows,wanted,strict=True),1):
                variant=case['variant'];library,function,reread,exports=retained_libraries[variant]
                library_id=library_ids[variant];roots=[];refresh_before={}
                for slot,payload in enumerate(case['before']):
                    if slot in case['reuse']:
                        previous,previous_slot=case['reuse'][slot];root=all_roots[previous][previous_slot]
                        if slot in case['refresh']:
                            assert slot==0;refresh_before[str(slot)]=root.snapshot().hex()
                            root.refresh_request(payload[:96])
                    else:root=Root(payload,case['name']+'/'+str(slot))
                    roots.append(root)
                all_roots[case['name']]=roots
                before=tuple(root.snapshot() for root in roots)
                assert_before(tuple(raw[GUARD:-GUARD] for raw in before),case)
                verify_guarded(before,before,planned['allocation_bytes'])
                spans=[[root.pointer-GUARD,root.pointer+root.payload_bytes+GUARD] for root in roots]
                ordered=sorted(spans);assert all(a[1]<=b[0] for a,b in zip(ordered,ordered[1:]))
                assert all(0<=length<=root.payload_bytes for root,length in zip(roots,case['lengths'],strict=True))
                reread();current_sources=verify_inputs(output,inputs);assert current_sources==source_check
                counts['source_checks']+=1
                emit_journal(journal,dict(stage='ATTEMPT',index=index,case=planned,
                    shared_library=library_id,source_check=current_sources))
                counts.update(attempts=counts['attempts']+1,state='ATTEMPTED_NOT_RETURNED',last_case=case['name'])
                record_progress(output,result,counts)
                args=[]
                for root,length in zip(roots,case['lengths'],strict=True):args.extend((root.pointer,length))
                actual=int(function(*args))
                counts.update(returns=counts['returns']+1,state='RETURNED_RAW_NOT_SAVED')
                emit_journal(journal,dict(stage='RETURN',index=index,name=case['name'],actual_u64=str(actual)))
                record_progress(output,result,counts)
                after=tuple(root.snapshot() for root in roots)
                record=dict(index=index,case=planned,normal_return=True,actual_u64=str(actual),
                    shared_library=library_id,before_guarded_hex=[raw.hex() for raw in before],
                    after_guarded_hex=[raw.hex() for raw in after],
                    before_request_refresh_guarded_hex=refresh_before,
                    allocation_ids=[root.identifier for root in roots],addresses=[str(root.pointer) for root in roots],
                    allocation_ranges=spans)
                raw_line=json.dumps(record,sort_keys=True,separators=(',',':'))+'\n'
                trace.write(raw_line);trace.flush();os.fsync(trace.fileno())
                counts.update(raw_records=counts['raw_records']+1,state='RAW_SAVED_NOT_CHECKED')
                emit_journal(journal,dict(stage='RAW',index=index,name=case['name'],record_sha256=sha(raw_line.encode())))
                record_progress(output,result,counts)
                verify_continuity(case,record,history,before,after)
                payloads,proof=validate_observation(case,actual,before,after)
                reread();current_sources=verify_inputs(output,inputs);assert current_sources==source_check
                counts['source_checks']+=1
                proofs.append(proof)
                if case['negative_control']:counts['caller_controls']+=1
                elif variant in PROVIDER_VARIANTS:counts['provider_witnesses']+=1
                else:counts['baseline']+=1
                counts.update(verified=counts['verified']+1,state='ENTRY_VERIFIED')
                emit_journal(journal,dict(stage='VERIFIED',index=index,name=case['name'],
                    proof=proof,source_check=current_sources))
                record_progress(output,result,counts)
                if index%100==0:
                    print(json.dumps(dict(phase='composition-host',attempts=counts['attempts'],returns=counts['returns'],
                        raw_records=counts['raw_records'],verified=counts['verified'],planned=len(rows)),sort_keys=True),flush=True)
        assert counts['attempts']==counts['returns']==counts['raw_records']==counts['verified']==len(rows)==1826
        assert (counts['baseline'],counts['provider_witnesses'],counts['caller_controls'],counts['source_checks'])==(1803,12,11,3652)
        result['observations']=collect_observation_summary(rows,proofs,history)
        assert verify_inputs(output,inputs)==source_check
        native.verify(built);assert identity(native_id['path'])==native_id
        for loaded in retained_libraries.values():loaded[2]()
        counts['state']='ALL_ENTRIES_VERIFIED'
        result.update(status='OBSERVED_PENDING_REPLAY',complete_loaded_text_checked_before_and_after_each_entry=True,
            complete_current_source_checks_before_and_after_each_entry=True,
            entry_current_source_ast_parses=2*counts['source_checks'],host_qualified=False)
        record_progress(output,result,counts)
        result['artifacts']=artifact_manifest(output);write_json(output/'report.json',result)
        replay=verify_saved(output)
        result.update(status='PASS',host_qualified=True,complete_readback=replay)
        write_json(output/'report.json',result);assert verify_saved(output)==replay
    except BaseException as error:
        result.update(status='FAIL',host_qualified=False,error=repr(error),traceback=traceback.format_exc())
        try:
            counts['terminal_state_before_failure']=counts['state'];counts['state']='FAILED'
            record_progress(output,result,counts)
            result['artifacts']=artifact_manifest(output);write_json(output/'report.json',result)
        except BaseException as save_error:
            if hasattr(error,'add_note'):error.add_note('Failure capture also failed: '+repr(save_error))
        raise
    return result

def verify_saved(output):
    """Read all original artifacts and replay all entries without compiling or calling a component."""
    output=Path(output).resolve();report_path=output/'report.json';original_report=identity(report_path)
    report=json.loads(report_path.read_bytes())
    assert report['schema']==SCHEMA and report['output']==str(output)
    assert report['status'] in ('OBSERVED_PENDING_REPLAY','PASS')
    assert report['host_qualified'] is (report['status']=='PASS')
    for name,value in scope().items():assert report[name]==value
    assert report['artifacts']==artifact_manifest(output)
    built,native_id=checked_native(report['native_report']['path']);assert native_id==report['native_report']
    assert report['source_binding']==built['binding']
    assert report['original_graph']==built['graph']
    assert report['original_native_text_binding']==built['native_text_binding'] and report['original_stack']==built['stack']
    source_check=verify_inputs(output,report['source_inputs']);assert source_check==report['source_check']
    assert report['entry_current_source_AST_reparse_required'] is True
    seed=(output/'seed.bin').read_bytes()
    assert seed==hashlib.sha256(b'HeptaKernel normal waitid staged ledger and siginfo histories v1').digest()
    rows=campaign(seed);wanted=inventory(rows);metrics=verify_plan(rows)
    assert json.loads((output/'case-inventory.json').read_bytes())==wanted
    assert metrics==report['metrics']
    controls=oracle_controls(rows)
    assert json.loads((output/'oracle-controls.json').read_bytes())==controls
    assert controls['rejection_count']==report['oracle_control_rejections']==994
    planned_sources={}
    for name,_,_,_,_ in CONTROL_ROWS:
        role,raw=controlled_source(name);planned_sources[name]=dict(role=role,source_sha256=sha(raw))
    assert json.loads((output/'planned-controlled-sources.json').read_bytes())==planned_sources
    assert set(report['control_reports'])==set(planned_sources)
    libraries={None:built['shared_library']}
    for name,control_id in report['control_reports'].items():
        path=output/'controlled-graphs'/name/'report.json'
        assert identity(path)==control_id
        control=json.loads(path.read_bytes());verify_variant(control,built,native_id)
        assert control['name']==name and identity(path)==control_id
        libraries[name]=control['shared_library']
    assert report['compiled_control_graphs']==14 and report['completed_control_compiler_invocations']==28
    assert report['component_graphs_loaded']==len(libraries)==15
    assert set(report['export_addresses'])=={'original'}|{row[0] for row in CONTROL_ROWS}
    for name,exports in report['export_addresses'].items():
        library=libraries[None if name=='original' else name]
        parsed=native.elf(Path(library['path']).read_bytes())
        assert set(exports)==set(native.EXPORTS)
        bases={int(exports[symbol])-parsed['symbols'][symbol]['value'] for symbol in native.EXPORTS}
        assert len(bases)==1 and min(map(int,exports.values()))>0
    history=new_history();proofs=[];actual_counts=Counter()
    with gzip.open(output/'calls.jsonl.gz','rt',encoding='utf-8',newline='\n') as trace,(output/'attempts.jsonl').open() as journal:
        for index,(case,planned) in enumerate(zip(rows,wanted,strict=True),1):
            library_id=libraries[case['variant']]
            assert json.loads(next(journal))==dict(stage='ATTEMPT',index=index,case=planned,
                shared_library=library_id,source_check=source_check)
            actual_counts['attempts']+=1;actual_counts['source_checks']+=1
            returned=json.loads(next(journal))
            assert returned['stage']=='RETURN' and returned['index']==index and returned['name']==case['name']
            actual=int(returned['actual_u64']);assert str(actual)==returned['actual_u64'] and 0<=actual<=MASK
            assert returned==dict(stage='RETURN',index=index,name=case['name'],actual_u64=str(actual))
            actual_counts['returns']+=1
            line=next(trace);record=json.loads(line)
            assert record['index']==index and record['case']==planned and record['normal_return'] is True
            assert record['actual_u64']==str(actual) and record['shared_library']==library_id
            assert json.loads(next(journal))==dict(stage='RAW',index=index,name=case['name'],record_sha256=sha(line.encode()))
            actual_counts['raw_records']+=1
            before=tuple(bytes.fromhex(value) for value in record['before_guarded_hex'])
            after=tuple(bytes.fromhex(value) for value in record['after_guarded_hex'])
            assert len(before)==len(after)==3
            verify_continuity(case,record,history,before,after)
            _,proof=validate_observation(case,actual,before,after);proofs.append(proof)
            assert json.loads(next(journal))==dict(stage='VERIFIED',index=index,name=case['name'],
                proof=proof,source_check=source_check)
            actual_counts['verified']+=1;actual_counts['source_checks']+=1
            if case['negative_control']:actual_counts['caller_controls']+=1
            elif case['variant'] in PROVIDER_VARIANTS:actual_counts['provider_witnesses']+=1
            else:actual_counts['baseline']+=1
        assert next(trace,None) is None and next(journal,None) is None
    counts=json.loads((output/'counters.json').read_bytes())
    assert counts==dict(actual_counts,state='ALL_ENTRIES_VERIFIED',last_case=rows[-1]['name'])
    assert (counts['attempts'],counts['returns'],counts['raw_records'],counts['verified'])==(1826,)*4
    assert (counts['baseline'],counts['provider_witnesses'],counts['caller_controls'],counts['source_checks'])==(1803,12,11,3652)
    mapping=dict(native_entry_attempts='attempts',native_entry_returns='returns',raw_observation_records='raw_records',
        verified_entries='verified',baseline_entries='baseline',provider_witness_entries='provider_witnesses',
        rejected_caller_control_entries='caller_controls',entry_source_checks='source_checks')
    for field,key in mapping.items():assert report[field]==counts[key]
    assert report['entry_current_source_ast_parses']==7304
    assert report['complete_loaded_text_checked_before_and_after_each_entry'] is True
    assert report['complete_current_source_checks_before_and_after_each_entry'] is True
    summary=collect_observation_summary(rows,proofs,history)
    assert report['observations']==summary
    if report['status']=='PASS':assert report['complete_readback']==summary
    assert verify_inputs(output,report['source_inputs'])==source_check
    assert report['artifacts']==artifact_manifest(output)
    assert identity(report_path)==original_report
    return summary

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output',type=Path)
    parser.add_argument('--native-report',type=Path)
    parser.add_argument('--prepare-only',action='store_true')
    parser.add_argument('--verify-only',type=Path,metavar='REPORT')
    args=parser.parse_args()
    if args.verify_only is not None:
        if args.output is not None or args.native_report is not None or args.prepare_only:
            parser.error('--verify-only cannot be combined with execution arguments')
        path=args.verify_only.resolve();before=identity(path);saved=json.loads(path.read_bytes())
        assert saved['schema']==SCHEMA and saved['status']=='PASS' and saved['host_qualified'] is True
        assert path==Path(saved['output'])/'report.json'
        replay=verify_saved(Path(saved['output']));assert replay==saved['complete_readback']
        assert identity(path)==before
        print(json.dumps(dict(status='SAVED_OBSERVATIONS_VERIFIED',records=replay['complete_records'],
            baseline_records=replay['baseline_records'],provider_witness_records=replay['provider_witness_records'],
            caller_controls=replay['negative_caller_control_records'],compiler_invocations_added=0,
            component_entries_added=0,full_linux_acceptance='HOLD'),sort_keys=True),flush=True)
        return
    if args.output is None:parser.error('--output is required')
    if args.prepare_only:
        if args.native_report is not None:parser.error('--prepare-only cannot name a native execution report')
        result=prepare(args.output)
    else:
        if args.native_report is None:parser.error('--native-report is required for host entries')
        result=run(args.output,args.native_report)
    print(json.dumps({name:result[name] for name in ('schema','status','native_entry_attempts',
        'native_entry_returns','verified_entries','runtime_qualified','full_linux_acceptance')},sort_keys=True),flush=True)
if __name__=='__main__':main()
