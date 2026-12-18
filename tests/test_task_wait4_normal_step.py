#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Owned wait4 step histories and saved replay. READY order remains source-bound.

The native READY counterexample changes its final value. Intermediate store
order with identical final bytes is SYNTHETIC_SOURCE_ONLY, never a native probe.
"""
from __future__ import annotations
import argparse, ast, ctypes as C, gzip, hashlib, json, os, struct, sys, traceback
from collections import Counter
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('Wait4 step host qualification requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import task_wait4_normal_step_build_support as native
sha,identity=native.sha,native.identity
MASK=(1<<64)-1
PIDMAX=(1<<31)-1
MAGIC=int.from_bytes(b'HIATL001','little')
PLAN_READY=int.from_bytes(b'HIATWP01','little')
READY=int.from_bytes(b'HIAW4S01','little')
SIZES=(64,128,640)
GUARD=64
TAIL=32
SCHEMA='heptakernel.task-wait4-normal-step-host.v1'
PREPARED='heptakernel.task-wait4-normal-step-prepared.v1'
CONTROL_SCHEMA='heptakernel.task-wait4-normal-step-controlled-graph.v1'
PROVIDER_VARIANTS=('planner-high-status','consumer-high-status','consumer-einval')
SEED_DOMAIN=b'HeptaKernel owned wait4 staged consumption and full private histories v1'
_PLANNER_HIGH=('planner','native_task_wait4_plan','  ret(status)\n',
    '  controlled_status:u64 = const() {"value":4294967296}\n  ret(controlled_status)\n')
_CONSUMER_HIGH=('owner','native_task_wait_consume','  v49:u64 = const() {"value":0}',
    '  v49:u64 = const() {"value":4294967296}')
_CONSUMER_EINVAL=('owner','native_task_wait_consume','  v49:u64 = const() {"value":0}',
    '  v49:u64 = const() {"value":18446744073709551594}')
CONTROL_SPECS={
    'planner-high-status':dict(changes=(_PLANNER_HIGH,),oracle_provider='planner-high-status',witness=None),
    'consumer-high-status':dict(changes=(_CONSUMER_HIGH,),oracle_provider='consumer-high-status',witness=None),
    'consumer-einval':dict(changes=(_CONSUMER_EINVAL,),oracle_provider='consumer-einval',witness=None),
    'low32-first-status':dict(changes=(
        ('caller','native_task_wait4_normal_step','  plan_ok:bool = compare.eq(plan_status,plan_zero)',
         '  plan_low:u32 = int.cast(plan_status) {"mode":"wrap"}\n  plan_low_zero:u32 = const() {"value":0}\n  plan_ok:bool = compare.eq(plan_low,plan_low_zero)'),
        _PLANNER_HIGH),oracle_provider='planner-high-status',witness='exit-0-any'),
    'low32-second-status':dict(changes=(
        ('caller','native_task_wait4_normal_step','  consume_ok:bool = compare.eq(consume_status,consume_zero)',
         '  consume_low:u32 = int.cast(consume_status) {"mode":"wrap"}\n  consume_low_zero:u32 = const() {"value":0}\n  consume_ok:bool = compare.eq(consume_low,consume_low_zero)'),
        _CONSUMER_HIGH),oracle_provider='consumer-high-status',witness='exit-0-any'),
    'publish-before-second-gate':dict(changes=(
        ('caller','native_task_wait4_normal_step','  consume_zero:u64 = const() {"value":0}',
         '  early_published:u32 = call(consume_live,consume_work) {"function":"w4s_publish"}\n  consume_zero:u64 = const() {"value":0}'),
        _CONSUMER_EINVAL),oracle_provider='consumer-einval',witness='exit-0-any'),
    'return-presence-from-consume-flag':dict(changes=(
        ('caller','w4s_publish','return_present_at:u64 = const() {"value":456}',
         'return_present_at:u64 = const() {"value":448}'),),oracle_provider=None,witness='state-29-1-any-1'),
    'result-from-wait-status':dict(changes=(
        ('caller','w4s_publish','linux_result_at:u64 = const() {"value":488}',
         'linux_result_at:u64 = const() {"value":496}'),),oracle_provider=None,witness='exit-0-any'),
    'truncated-published-epoch':dict(changes=(
        ('caller','w4s_publish','  public_80_written:u32 = call(start_work,public_80_at,epoch_after)',
         '  epoch_low:u32 = int.cast(epoch_after) {"mode":"wrap"}\n  epoch_widened:u64 = int.cast(epoch_low) {"mode":"wrap"}\n  public_80_written:u32 = call(start_work,public_80_at,epoch_widened)'),),
         oracle_provider=None,witness='exit-0-any'),
    'stale-event-epoch-on-echild':dict(changes=(
        ('caller','w4s_publish','event_epoch:u64 = select(is_normal,original_event_epoch,zero)',
         'event_epoch:u64 = select(is_normal,original_event_epoch,original_event_epoch)'),),
         oracle_provider=None,witness='state-29-3-any-0'),
    'ready-wrong-value':dict(changes=(
        ('caller','w4s_publish','  public_ready:u64 = const() {"value":3544424391007881544}',
         '  public_ready:u64 = const() {"value":1}'),),oracle_provider=None,witness='exit-0-any'),
    'skip-live-commit':dict(changes=(
        ('caller','w4s_publish','  publish_ledger_copied:u32 = call(publish_ledger,start_live) {"function":"w4s_copy"}\n',''),),
         oracle_provider=None,witness='exit-0-any')}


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


def ledger(state=2,epoch=7,code=7,kind=60,child=29):
    values=[MAGIC,1,epoch,11,0x100000003,11,0,0,0,0,0,0,0,0,0,0]
    if state:
        values[6:]=[child,0x200000005,11,0x100000003,state,0,0,0,child,0]
        if state>=2:values[11]=(code&255)<<8;values[12]=max(1,epoch-1);values[15]=kind
        if state==3:values[13]=epoch
    return words(*values)

def request(live,pid=MASK,options=0):
    return words(*[1,word(live,16),word(live,24),word(live,32),pid,options,0,0])

def classify(q,live):
    state=word(live,80)
    if state in (0,3) or (q[4]==1 and q[5]!=word(live,48)):return 2
    if state==2:return 3
    return 1 if q[6]&1 else 0

def wait_check(q,live):
    if q[0]!=1 or q[7]!=0:return (-22)&MASK
    if not ((q[4]==0 and q[5]==0) or (q[4]==1 and 1<=q[5]<=PIDMAX)):return (-22)&MASK
    if q[6]>1:return (-95)&MASK
    if not canonical(live):return (-5)&MASK
    if q[1]!=word(live,16) or q[2]!=word(live,24) or q[3]!=word(live,32):return (-11)&MASK
    if classify(q,live)==3 and word(live,16)==MASK:return (-75)&MASK
    return 0

def plan_bytes(qbytes,live):
    q=struct.unpack('<8Q',qbytes);d=classify(q,live);normal=d==3
    result=word(live,48) if normal else (-10)&MASK if d==2 else 0
    status=word(live,88) if normal else 0
    return (words(*[PLAN_READY,1,64,128,288,d,result,status])+qbytes+live+
        words(*[int(normal),int(d!=0),int(normal),0]))

def provider_for_variant(variant):
    return None if variant is None else CONTROL_SPECS[variant]['oracle_provider']

def prediction(before,lengths,provider_variant=None):
    assert len(before)==len(lengths)==3
    assert provider_variant is None or provider_variant in PROVIDER_VARIANTS
    assert all(isinstance(n,int) and 0<=n<=len(value) for n,value in zip(lengths,before,strict=True))
    assert all(len(value)>=size for value,size in zip(before,SIZES,strict=True))
    raw,live,work=before
    info=dict(planner_called=False,owner_plan_called=False,staged=False,consumer_called=False,
        planner_status=None,consumer_status=None,disposition=None,private_consumed=False,live_consumed=False,
        provider_variant=provider_variant,refusal_stage=None)
    def refused(status,stage,new=None):
        info['refusal_stage']=stage
        return status,(raw,live,work if new is None else bytes(new)),info
    if tuple(lengths)!=SIZES:return refused((-22)&MASK,'shape')
    info['planner_called']=True
    r=struct.unpack('<8Q',raw[:64]);pid=r[4]&0xffffffff;options=r[5]&0xffffffff
    status=0
    if r[0]!=1 or r[6]!=0 or r[7]!=0:status=(-22)&MASK
    elif options&0x1ffffff4:status=(-22)&MASK
    elif pid==0x80000000:status=(-3)&MASK
    elif options&0xfffffffe:status=(-95)&MASK
    elif pid!=0xffffffff and not 1<=pid<=PIDMAX:status=(-95)&MASK
    if status:
        info['planner_status']=status
        return refused(status,'raw_preflight')
    qbytes=words(*[1,r[1],r[2],r[3],0 if pid==0xffffffff else 1,0 if pid==0xffffffff else pid,options,0])
    q=struct.unpack('<8Q',qbytes);new=bytearray(work)
    new[320:328]=bytes(8);new[256:320]=qbytes;info['owner_plan_called']=True
    status=wait_check(q,live[:128])
    if status==0:new[320:608]=plan_bytes(qbytes,live[:128])
    if provider_variant=='planner-high-status':status=1<<32
    info['planner_status']=status
    if status:return refused(status,'planner',new)
    new[128:256]=live[:128];info['staged']=True;info['consumer_called']=True
    plan=bytes(new[320:608]);staged=bytes(new[128:256]);stored_q=plan[64:128]
    status=wait_check(struct.unpack('<8Q',stored_q),staged)
    if status==0 and plan!=plan_bytes(stored_q,staged):status=(-5)&MASK
    if status:
        info['consumer_status']=status
        return refused(status,'consumer_validation',new)
    p=struct.unpack('<36Q',plan);l=list(struct.unpack('<16Q',staged));d=p[5]
    info['disposition']=d
    if d==3:
        l[13]=l[2]+1;l[10]=3;l[2]+=1;info['private_consumed']=True
    next_live=words(*l);new[128:256]=next_live;new[608:640]=words(*[d,p[6],p[7],p[34]])
    status=(1<<32) if provider_variant=='consumer-high-status' else ((-22)&MASK) if provider_variant=='consumer-einval' else 0
    info['consumer_status']=status
    if status:return refused(status,'consumer_controlled_return',new)
    new[:128]=words(*[READY,1,128,d,p[33],p[6],p[34],p[7],p[6] if d==3 else 0,p[32],
        l[2],l[12] if d==3 else 0,0,0,0,0])
    info['live_consumed']=d==3
    return 0,(raw,next_live+live[128:],bytes(new)),info

def protected_payloads(payloads):
    raw,live,work=payloads
    return raw,live,work[:128],work[640:]

def protocol_payloads(payloads):
    return (payloads[2][128:640],)

def rejection_reasons(actual,after,expected,expected_after):
    result=[]
    if actual!=expected:result.append('full_u64_return')
    if protected_payloads(after)!=protected_payloads(expected_after):result.append('protected_bytes')
    if protocol_payloads(after)!=protocol_payloads(expected_after):result.append('complete_private_bytes')
    return result

def assert_before(actual,case):
    assert tuple(actual)==tuple(case['before']),(case['name'],'complete before image differs')


def campaign(seed):
    rows=[];by_name={}
    def add(name,raw,live,*,group,declared=SIZES,previous=None,variant=None,negative=False):
        assert name not in by_name and len(raw)==64 and len(live)==128
        reuse={};refresh=[]
        if previous is None:
            initial=bytearray(pattern(seed,name+'/work',640))
            if len(rows)%2==0:initial[:8]=words(READY);initial[320:328]=words(PLAN_READY)
            payloads=[raw,live,bytes(initial)]
            before=tuple(value+pattern(seed,name+'/'+str(slot)+'/tail',max(size,length)+TAIL-size)
                for slot,(value,size,length) in enumerate(zip(payloads,SIZES,declared,strict=True)))
        else:
            prior=by_name[previous];before=list(prior['expected_after'])
            assert live==before[1][:128] and tuple(declared)==SIZES
            reuse={slot:(previous,slot) for slot in range(3)}
            if raw!=before[0][:64]:
                before[0]=raw+before[0][64:];refresh=[0]
            before=tuple(before)
        expected,after,model=prediction(before,declared,provider_for_variant(variant))
        row=dict(name=name,group=group,before=before,lengths=tuple(declared),expected_result=expected,
            expected_after=after,model=model,reuse=reuse,refresh=refresh,variant=variant,negative_control=negative)
        rows.append(row);by_name[name]=row
        return row
    for code in range(256):
        for selector in ('any','exact'):
            live=ledger(code=code,epoch=(1<<32)+7,kind=60 if code%2==0 else 231)
            add(f'exit-{code}-{selector}',request(live,MASK if selector=='any' else 29,code&1),live,group='exit_bytes')
    for child in (1,29,PIDMAX):
        for state in range(4):
            for selector in ('any','exact','miss'):
                for option in (0,1):
                    live=ledger(state,code=255,epoch=11,child=child)
                    pid=MASK if selector=='any' else child if selector=='exact' else 17
                    add(f'state-{child}-{state}-{selector}-{option}',request(live,pid,option),live,group='matrix')
    for pid in (MASK,0xffffffff,0xdeadbeef0000001d,0x800000007fffffff):
        for option in (0,1,0xdeadbeef00000000,0x8000000000000001):
            for state in (1,2):
                live=ledger(state)
                add(f'low32-{pid}-{option}-{state}',request(live,pid,option),live,group='scalar_low32')
    for epoch in (1,2,(1<<32)+5,MASK-1,MASK):
        for state in range(4):
            for option in (0,1):
                live=ledger(state,code=255,epoch=epoch)
                add(f'epoch-{epoch}-{state}-{option}',request(live,options=option),live,group='epoch_edges')
    good=ledger();raw=request(good)
    for index in (0,6,7):
        for value in (0,1,2,(1<<32),MASK):
            if word(raw,index*8)!=value:
                add(f'raw-format-{index}-{value}',changed(raw,index*8,value),good,group='raw_format')
    for pid in (MASK,0,0x80000000,0x80000001,29):
        for option in (0,1,2,4,8,0x1000000,0x20000000,0x40000000,0x80000000,0xe000000b):
            add(f'raw-priority-{pid}-{option}',request(good,pid,option),good,group='raw_priorities')
    for index in (1,2,3):
        for value in (0,word(raw,index*8)^1,word(raw,index*8)^(1<<32),MASK):
            add(f'raw-authority-{index}-{value}',changed(raw,index*8,value),good,group='authority')
    for index in range(16):
        for value in sorted(set((0,word(good,index*8)^1,word(good,index*8)^(1<<32),MASK))):
            if value!=word(good,index*8):
                add(f'ledger-word-{index}-{value}',raw,changed(good,index*8,value),group='ledger_words')
    for slot,size in enumerate(SIZES):
        for length in (0,size-1,size+1):
            declared=list(SIZES);declared[slot]=length
            add(f'exact-shape-{slot}-{length}',raw,good,declared=tuple(declared),group='shapes')
    assert len(rows)==801
    for variant in PROVIDER_VARIANTS:
        for child in (1,29,PIDMAX):
            for code in (0,255):
                live=ledger(code=code,epoch=(1<<32)+9,child=child);raw=request(live,child,code&1)
                prefix=f'{variant}-child{child}-exit{code}'
                controlled=add(prefix+'-controlled',raw,live,group='provider_witness',variant=variant)
                retry=add(prefix+'-retry',raw,controlled['expected_after'][1][:128],
                    group='provider_retry',previous=controlled['name'])
                stale=add(prefix+'-stale',raw,retry['expected_after'][1][:128],
                    group='provider_stale',previous=retry['name'])
                now=stale['expected_after'][1][:128]
                add(prefix+'-fresh-echild',request(now,child,code&1),now,
                    group='provider_fresh_echild',previous=stale['name'])
    for child in (1,29,PIDMAX):
        live=ledger(code=255,epoch=(1<<32)+19,child=child);raw=request(live)
        success=add(f'success-then-badraw-{child}-success',raw,live,group='success_then_bad_raw')
        current=success['expected_after'][1][:128]
        add(f'success-then-badraw-{child}-bad',changed(raw,56,1),current,
            group='success_then_bad_raw',previous=success['name'])
    assert len(rows)==879
    for name,spec in CONTROL_SPECS.items():
        if name in PROVIDER_VARIANTS:continue
        witness=by_name[spec['witness']]
        add('caller-control-'+name,witness['before'][0][:64],witness['before'][1][:128],
            group='caller_controls',variant=name,negative=True)
    assert len(rows)==len(by_name)==888
    return rows

def inventory(rows):
    return [dict(name=row['name'],group=row['group'],lengths=list(row['lengths']),
        allocation_bytes=list(map(len,row['before'])),before_sha256=list(map(sha,row['before'])),
        expected_u64=str(row['expected_result']),model=row['model'],
        expected_protected_after_sha256=list(map(sha,protected_payloads(row['expected_after']))),
        expected_private_protocol_sha256=list(map(sha,protocol_payloads(row['expected_after']))),
        reuse={str(k):list(v) for k,v in row['reuse'].items()},request_refresh_slots=row['refresh'],
        complete_private_before_reuse_required=2 in row['reuse'],variant=row['variant'],
        negative_control=row['negative_control']) for row in rows]

def planned_metrics(rows):
    changed_pairs=sum(len({change[0] for change in spec['changes']}) for spec in CONTROL_SPECS.values())
    return dict(planned_entries=len(rows),groups=dict(sorted(Counter(row['group'] for row in rows).items())),
        planned_baseline_entries=sum(row['variant'] is None for row in rows),
        planned_provider_witness_entries=sum(row['variant'] in PROVIDER_VARIANTS for row in rows),
        planned_negative_control_entries=sum(row['negative_control'] for row in rows),
        planned_control_graphs=len(CONTROL_SPECS),planned_control_source_pairs=changed_pairs,
        planned_control_compiler_invocations=2*changed_pairs,
        planned_reused_roots=sum(len(row['reuse']) for row in rows),
        planned_request_refreshes=sum(len(row['refresh']) for row in rows),
        planned_unique_allocations=3*len(rows)-sum(len(row['reuse']) for row in rows),
        planned_payload_bytes=sum(sum(map(len,row['before'])) for row in rows),
        planned_guard_bytes=len(rows)*6*GUARD,public_bytes=128,private_bytes=512,
        native_write_order_probe=False,READY_write_order_evidence='SYNTHETIC_SOURCE_ONLY',
        predicted_only=True,actual_execution_counts_from_journal_only=True)

def verify_plan(rows):
    metrics=planned_metrics(rows)
    assert (metrics['planned_entries'],metrics['planned_baseline_entries'],metrics['planned_provider_witness_entries'],
        metrics['planned_negative_control_entries'])==(888,861,18,9)
    assert (metrics['planned_control_graphs'],metrics['planned_control_source_pairs'],
        metrics['planned_control_compiler_invocations'])==(12,15,30)
    assert (metrics['planned_reused_roots'],metrics['planned_request_refreshes'],
        metrics['planned_unique_allocations'])==(171,21,2493)
    assert metrics['groups']==dict(authority=12,caller_controls=9,epoch_edges=40,exit_bytes=512,ledger_words=62,
        matrix=72,provider_fresh_echild=18,provider_retry=18,provider_stale=18,provider_witness=18,
        raw_format=12,raw_priorities=50,scalar_low32=32,shapes=9,success_then_bad_raw=6)
    assert all(len(case['before'])==3 and all(len(raw)>=max(size,length)+TAIL
        for raw,size,length in zip(case['before'],SIZES,case['lengths'],strict=True)) for case in rows)
    assert all(not case['negative_control'] or case['variant'] not in PROVIDER_VARIANTS for case in rows)
    return metrics


def controlled_sources(name):
    spec=CONTROL_SPECS[name];modules=dict(caller=native,planner=native.planner,owner=native.owner);changed_sources={}
    for role,function,old,new in spec['changes']:
        module=modules[role];original=module.SOURCE.read_bytes();assert sha(original)==module.SOURCE_SHA256
        raw=changed_sources.get(role,original);start=raw.index(b'fn '+function.encode()+b'(')
        end=raw.index(b'\nend\n',start)+5;body=raw[start:end];old=old.encode();new=new.encode()
        assert body.count(old)==1,(name,role,function,'controlled token count')
        revised=body.replace(old,new,1);changed_sources[role]=raw[:start]+revised+raw[end:]
    for role,raw in changed_sources.items():
        module=modules[role]
        assert raw!=module.SOURCE.read_bytes() and raw.endswith(b'end\n') and b'\n\n' not in raw
        assert tuple(x.decode() for x in native.re.findall(rb'^fn ([A-Za-z_0-9]+)\(',raw,native.re.M))==module.FUNCTIONS
        imports=native.IMPORTS if role=='caller' else (native.planner.PROVIDER,) if role=='planner' else ()
        assert tuple(x.decode() for x in native.re.findall(rb'^import ([A-Za-z_0-9]+)\(',raw,native.re.M))==imports
        for export in imports:assert raw.count(b'"function":"'+export.encode()+b'"')==1
        assert all(token not in raw for token in (b'x86.',b'buffer.address',b'borrow.address',b'mmio.'))
    return changed_sources

def planned_control_sources():
    return {name:{role:dict(bytes=len(raw),sha256=sha(raw)) for role,raw in controlled_sources(name).items()}
        for name in CONTROL_SPECS}

def source_publication_order():
    raw=native.SOURCE.read_bytes();assert sha(raw)==native.SOURCE_SHA256
    start=raw.index(b'fn w4s_publish(');end=raw.index(b'\nend\n',start)+5;body=raw[start:end]
    assert not native.re.search(rb'^\s*(?:branch|jump)\b',body,native.re.M)
    names=(b'public_120_written:u32',b'publish_ledger_copied:u32',b'public_ready_written:u32')
    assert all(body.count(name)==1 for name in names)
    positions=[body.index(name) for name in names];assert positions==sorted(positions)
    return dict(status='SOURCE_ORDER_BOUND',evidence_kind='SYNTHETIC_SOURCE_ONLY',source_sha256=sha(raw),
        function='w4s_publish',token_offsets=dict(zip((x.decode() for x in names),positions,strict=True)),
        required_order=['public_payload','live_ledger','public_READY_last'],
        native_write_order_probe=False,native_READY_control='ready-wrong-value',
        source_only_counterexample='READY_before_payload_and_ledger_with_identical_final_bytes')

def oracle_controls(rows):
    """Perturb every modeled root byte; only stdlib bytes and scalar predicates run here."""
    cases=[next(row for row in rows if row['name']=='exit-255-any'),
        next(row for row in rows if row['variant']=='consumer-high-status')]
    checks=[]
    for case in cases:
        for root,size in enumerate(SIZES):
            for at in range(size):
                after=list(case['expected_after']);change=bytearray(after[root]);change[at]^=1;after[root]=bytes(change)
                reasons=rejection_reasons(case['expected_result'],after,case['expected_result'],case['expected_after'])
                key='complete_private_bytes' if root==2 and at>=128 else 'protected_bytes'
                assert key in reasons;checks.append(dict(case=case['name'],root=root,offset=at,reasons=reasons))
        for root in range(3):
            after=list(case['expected_after']);change=bytearray(after[root]);change[-1]^=128;after[root]=bytes(change)
            reasons=rejection_reasons(case['expected_result'],after,case['expected_result'],case['expected_after'])
            assert 'protected_bytes' in reasons
            checks.append(dict(case=case['name'],root=root,offset=len(change)-1,reasons=reasons))
        for actual in (case['expected_result']^(1<<32),case['expected_result']^(1<<63)):
            reasons=rejection_reasons(actual,case['expected_after'],case['expected_result'],case['expected_after'])
            assert reasons==['full_u64_return'];checks.append(dict(case=case['name'],changed_u64=str(actual),reasons=reasons))
    guards=[];good=cases[0];before=guarded(good['before']);after=guarded(good['expected_after'])
    for root in range(3):
        for at in (0,len(after[root])-1):
            altered=list(after);data=bytearray(altered[root]);data[at]^=1;altered[root]=bytes(data)
            try:verify_guarded(before,altered,list(map(len,good['before'])))
            except AssertionError:pass
            else:raise AssertionError(('guard-control-not-rejected',root,at))
            guards.append(dict(root=root,offset=at,rejected=True))
    assert len(checks)+len(guards)==1680
    return dict(status='PASS',kind='pure-model-comparator-controls',rejected=checks,guard_rejections=guards,
        rejection_count=len(checks)+len(guards),uncompared_private_bytes=0,
        compiler_executions=0,native_entries=0)

def provider_witness(case,actual,before,after):
    variant=case['variant'];assert variant in PROVIDER_VARIANTS
    assert word(before[1],80)==2 and word(before[1],16)<MASK
    assert actual==(((-22)&MASK) if variant=='consumer-einval' else 1<<32)
    assert after[0]==before[0] and after[1]==before[1] and after[2][:128]==before[2][:128]
    q=after[2][256:320];plan=after[2][320:608]
    assert plan==plan_bytes(q,before[1][:128]) and word(plan,40)==3
    epoch=word(before[1],16);private_consumed=variant!='planner-high-status'
    if private_consumed:
        wanted=before[1][:128]
        for at,value in ((104,epoch+1),(80,3),(16,epoch+1)):wanted=changed(wanted,at,value)
        assert after[2][128:256]==wanted and wanted!=before[1][:128]
        assert after[2][608:640]==words(3,word(before[1],48),word(before[1],88),1)
    else:
        assert after[2][128:256]==before[2][128:256]
        assert after[2][608:640]==before[2][608:640]
    return dict(name=case['name'],variant=variant,actual_u64=str(actual),
        private_consumption_proved=private_consumed,consumer_not_reached=not private_consumed,
        planner_plan_completed=True,live_ledger_preserved=True,public128_preserved=True,
        old_epoch=str(epoch),staged_epoch=str(epoch+1) if private_consumed else None,
        event_epoch=str(word(before[1],96)),staged_ledger_sha256=sha(after[2][128:256]),
        raw_private512_sha256=sha(after[2][128:640]),original_plan_sha256=sha(plan))

def validate_observation(case,actual,before_guarded,after_guarded):
    before=tuple(value[GUARD:-GUARD] for value in before_guarded);assert_before(before,case)
    after=verify_guarded(before_guarded,after_guarded,list(map(len,case['before'])))
    assert isinstance(actual,int) and 0<=actual<=MASK
    assert after[0]==before[0]
    for root,size in enumerate(SIZES):assert after[root][size:]==before[root][size:]
    expected,expected_after,info=prediction(before,case['lengths'],provider_for_variant(case['variant']))
    assert expected==case['expected_result'] and expected_after==case['expected_after'] and info==case['model']
    reasons=rejection_reasons(actual,after,expected,expected_after);witness=None
    if case['negative_control']:
        assert reasons,(case['name'],'compiled caller control was not distinguished')
    else:
        assert not reasons,(case['name'],actual,expected,reasons)
        if actual:assert after[1]==before[1] and after[2][:128]==before[2][:128]
        if case['variant'] in PROVIDER_VARIANTS:witness=provider_witness(case,actual,before,after)
    return after,dict(rejection_reasons=reasons if case['negative_control'] else [],provider_witness=witness,
        full_u64_return=str(actual),live_consumed=info['live_consumed'] if not case['negative_control'] else False)


def verify_variant(report,built,native_id):
    assert report['schema']==CONTROL_SCHEMA and report['status']=='COMPILED_CONTROL'
    assert report['base_native_report']==native_id==identity(native_id['path'])
    assert report['source_binding']==built['binding']==native.source_binding()
    assert report['compilers']==built['compilers']
    for row in report['compilers'].values():assert identity(row['path'])==row
    sources=controlled_sources(report['name']);roles=[name for name in native.ROLES if name in sources]
    assert report['replaced_roles']==roles
    rows=report['objects'];assert set(rows)==set(native.ROLES);output=Path(report['output'])
    assert output.is_absolute()
    for role in native.ROLES:
        if role not in sources:
            assert rows[role]==built['objects'][role]
            continue
        changed_object=rows[role];path=Path(changed_object['path']);source=sources[role]
        assert path.parent==(output/'objects').resolve()
        assert path.with_suffix('.hepta').read_bytes()==source
        assert report['controlled_sources'][role]==identity(path.with_suffix('.hepta'))
        assert changed_object['source_sha256']==sha(source)
        assert changed_object['compiler_sha256']==built['compilers']['disjoint']['sha256']
        assert changed_object['empty_PATH_identical_compiles']==2
        raw=path.read_bytes()
        for generation in range(2):
            assert path.with_name(f'{path.stem}.compile-{generation}.stdout').read_bytes()==raw
            assert path.with_name(f'{path.stem}.compile-{generation}.stderr').read_bytes()==b''
    assert set(report['controlled_sources'])==set(sources)
    native.inspect_rows(rows)
    assert set(report['compile_files'])=={p.name for p in (output/'objects').iterdir() if p.is_file()}
    for record in report['compile_files'].values():assert identity(record['path'])==record
    assert report['source_pair_attempts']==[dict(role=role,source_sha256=sha(sources[role]),status='PAIR_RETURNED') for role in roles]
    graph=report['graph'];native.verify_gate(graph,report['gate_files'],rows,output)
    assert report['shared_library']==identity(graph['linked']['path'])
    assert report['shared_library']['sha256']==graph['linked']['shared_sha256']
    assert report['native_text_binding']==native.text_bindings(rows,graph['linked']['path'])
    assert report['stack']==native.measure_stack(graph['linked']['path'])
    assert set(report['stack']['exports'])==set(native.EXPORTS)
    assert report['stack']['required_stack_bytes']<=report['stack']['fixed_stack_bytes']==65536
    assert (report['changed_complete_objects'],report['unchanged_complete_objects'],
        report['completed_source_pairs'],report['completed_compiler_invocations'])==(len(roles),3-len(roles),len(roles),2*len(roles))
    assert report['component_entry_calls']==0 and report['production_component_qualified'] is False
    assert report['old_report_rebased'] is report['runtime_qualified'] is False
    assert report['full_linux_acceptance']=='HOLD'
    return report

def build_variant(output,name,built,native_id):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    report=dict(schema=CONTROL_SCHEMA,status='FAIL',name=name,output=str(output),
        base_native_report=native_id,source_binding=built['binding'],compilers=built['compilers'],
        component_entry_calls=0,production_component_qualified=False,old_report_rebased=False,
        runtime_qualified=False,full_linux_acceptance='HOLD',completed_compiler_invocations=0,
        completed_source_pairs=0,source_pair_attempts=[],
        compiler_count_scope='completed two-generation component source pairs; a failed pair may contain additional raw compiler attempts; admission and linking are separate')
    write_json(output/'report.json',report)
    try:
        sources=controlled_sources(name);roles=[role for role in native.ROLES if role in sources]
        objects=output/'objects';objects.mkdir();rows=dict(built['objects'])
        compiler=Path(built['compilers']['disjoint']['path'])
        for role in roles:
            source=sources[role];attempt=dict(role=role,source_sha256=sha(source),status='ENTERING_PAIR')
            report['source_pair_attempts'].append(attempt);write_json(output/'report.json',report)
            assert identity(compiler)==built['compilers']['disjoint']
            changed_object=native.compile_source(objects,compiler,source,name='controlled-'+role)
            report['completed_source_pairs']+=1;report['completed_compiler_invocations']+=2
            attempt['status']='PAIR_RETURNED';rows[role]=changed_object;report['objects']=dict(rows)
            write_json(output/'report.json',report)
        native.inspect_rows(rows);report.update(objects=rows,replaced_roles=roles)
        write_json(output/'report.json',report)
        paths=[Path(rows[key]['path']) for key in native.ROLES]
        hashes=[rows[key]['object_sha256'] for key in native.ROLES]
        gate_dir=output/'admission';gate_dir.mkdir()
        core=Path(built['compilers']['core']['path']);assert identity(core)==built['compilers']['core']
        graph=native.unified.admit_and_link(core,gate_dir,paths,exported=native.EXPORT,expected_object_sha256=hashes)
        report.update(status='COMPILED_CONTROL',changed_complete_objects=len(roles),unchanged_complete_objects=3-len(roles),
            controlled_sources={role:identity(Path(rows[role]['path']).with_suffix('.hepta')) for role in roles},
            graph=dict(object_paths=list(map(str,paths)),object_sha256=hashes,**graph),
            shared_library=identity(graph['linked']['path']),
            compile_files={p.name:identity(p) for p in sorted(objects.iterdir()) if p.is_file()},
            gate_files={filename:identity(gate_dir/filename) for filename in ('bundle.bin','gate-output.bin','gate-workspace.bin')},
            native_text_binding=native.text_bindings(rows,graph['linked']['path']),stack=native.measure_stack(graph['linked']['path']))
        verify_variant(report,built,native_id)
    except BaseException as error:
        report.update(status='FAIL',error=repr(error),traceback=traceback.format_exc())
        try:write_json(output/'report.json',report)
        except BaseException as save_error:
            if hasattr(error,'add_note'):error.add_note('Failure report save also failed: '+repr(save_error))
        raise
    write_json(output/'report.json',report)
    return report


def scope():
    return dict(runtime_qualified=False,default_wait4_qualified=False,default_waitid_qualified=False,
        default_x32_waitid_qualified=False,actual_user_copyout=False,actual_task_or_uid_authentication=False,
        concurrent_atomicity=False,hard_fault_rollback=False,actual_wait_syscalls=0,actual_task_terminations=0,
        direct_provider_entry_calls=0,internal_provider_call_count_measured=False,
        privileged_operations_executed=0,guest_executions=0,full_linux_acceptance='HOLD')

def prepare(output):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    result=dict(schema=PREPARED,status='FAIL',output=str(output),host_qualified=False,
        native_entry_attempts=0,native_entry_returns=0,verified_entries=0,**scope())
    write_json(output/'report.json',result)
    try:
        binding=native.source_binding();inputs=save_inputs(output);sources=verify_inputs(output,inputs)
        seed=hashlib.sha256(SEED_DOMAIN).digest();(output/'seed.bin').write_bytes(seed);rows=campaign(seed)
        write_json(output/'case-inventory.json',inventory(rows));controls=oracle_controls(rows)
        write_json(output/'oracle-controls.json',controls)
        write_json(output/'planned-controlled-sources.json',planned_control_sources())
        order=source_publication_order();write_json(output/'source-publication-order.json',order)
        result.update(status='PREPARED',source_binding=binding,source_inputs=inputs,source_check=sources,
            required_tool_source_snapshot={name:row for name,row in inputs.items() if name.startswith('tools/')},
            metrics=verify_plan(rows),oracle_control_rejections=controls['rejection_count'],
            source_publication_order=order,model_only=True,compiler_executions=0,native_entries=0,
            artifacts=artifact_manifest(output))
    except BaseException as error:
        result.update(status='FAIL',error=repr(error),traceback=traceback.format_exc(),artifacts=artifact_manifest(output))
        write_json(output/'report.json',result);raise
    write_json(output/'report.json',result)
    return result

def collect_observation_summary(rows,proofs,history):
    metrics=verify_plan(rows);providers=[];controls=[];refusals=consumed=0
    assert len(proofs)==len(rows)
    for case,proof in zip(rows,proofs,strict=True):
        if case['negative_control']:
            assert proof['rejection_reasons'];controls.append(dict(name=case['variant'],case=case['name'],**proof))
        elif case['variant'] in PROVIDER_VARIANTS:
            assert proof['provider_witness'] is not None;providers.append(proof['provider_witness'])
        else:
            refusals+=int(proof['full_u64_return'])!=0;consumed+=proof['live_consumed']
    assert len(providers)==18 and Counter(item['variant'] for item in providers)==Counter({name:6 for name in PROVIDER_VARIANTS})
    assert len(controls)==9 and {item['name'] for item in controls}==set(CONTROL_SPECS)-set(PROVIDER_VARIANTS)
    assert history['reuses']==metrics['planned_reused_roots']==171
    assert history['refreshes']==metrics['planned_request_refreshes']==21
    assert len(history['allocations'])==metrics['planned_unique_allocations']==2493
    private=sum(w['private_consumption_proved'] for w in providers)
    assert private==12 and sum(w['consumer_not_reached'] for w in providers)==6
    return dict(status='PASS',complete_records=len(rows),baseline_records=861,provider_witness_records=18,
        negative_caller_control_records=9,provider_witnesses=providers,rejected_caller_controls=controls,
        private_consumption_then_refusal_witness_records=private,planner_high_status_witness_records=6,
        baseline_nonzero_returns_with_live128_public128_preserved=refusals,baseline_live_logical_consumptions=consumed,
        actual_retained_root_reuses=history['reuses'],actual_explicit_request_refreshes=history['refreshes'],
        actual_unique_allocations=len(history['allocations']),complete_payload_bytes_archived=metrics['planned_payload_bytes'],
        complete_before_and_after_payload_bytes_archived=2*metrics['planned_payload_bytes'],
        complete_before_and_after_private_bytes_archived=2*len(rows)*512,
        guard_bytes_per_observation_side=metrics['planned_guard_bytes'],
        complete_attempt_return_raw_verified_journal=True,complete_request_ledger_public_private_replay=True,
        complete_private_bytes_compared=True,private_scratch_is_not_public_ABI=True,
        native_write_order_probe=False,READY_write_order_evidence='SYNTHETIC_SOURCE_ONLY',
        saved_replay_compiler_invocations_added=0,saved_replay_component_entries_added=0,full_linux_acceptance='HOLD')


def guarded(payloads):return tuple(b'\x69'*GUARD+value+b'\xb7'*GUARD for value in payloads)


def verify_guarded(before,after,sizes):
    assert len(before)==len(after)==len(sizes)==3
    for old,new,size in zip(before,after,sizes,strict=True):
        assert len(old)==len(new)==size+2*GUARD
        assert old[:GUARD]==new[:GUARD]==b'\x69'*GUARD
        assert old[-GUARD:]==new[-GUARD:]==b'\xb7'*GUARD
    return tuple(value[GUARD:-GUARD] for value in after)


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


def new_history():
    return dict(allocations={},latest={},case_roots={},terminal={},reuses=0,refreshes=0)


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


class Root:
    def __init__(self,payload,identifier):
        raw=b'\x69'*GUARD+payload+b'\xb7'*GUARD
        self.owner=C.create_string_buffer(raw,len(raw))
        self.pointer=C.addressof(self.owner)+GUARD;self.identifier=identifier
        self.payload_bytes=len(payload)
    def snapshot(self):return self.owner.raw
    def refresh_request(self,raw):
        assert len(raw)==64 and self.payload_bytes>=64
        C.memmove(self.pointer,raw,64)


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
                assert before[index]==old[:GUARD]+payload[:64]+old[GUARD+64:]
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


def run(output,native_report):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    result=dict(schema=SCHEMA,status='STARTED',output=str(output),host_qualified=False,
        compiled_control_graphs=0,completed_control_source_pairs=0,completed_control_compiler_invocations=0,
        control_count_scope='completed controlled graphs; incomplete graph pair counts remain in each raw controlled report',control_reports={},**scope())
    counts=new_counts();record_progress(output,result,counts)
    try:
        built,native_id=checked_native(native_report)
        result.update(native_report=native_id,source_binding=built['binding'],original_graph=built['graph'],
            original_native_text_binding=built['native_text_binding'],original_stack=built['stack'])
        seed=hashlib.sha256(SEED_DOMAIN).digest()
        (output/'seed.bin').write_bytes(seed);rows=campaign(seed);wanted=inventory(rows)
        metrics=verify_plan(rows);write_json(output/'case-inventory.json',wanted)
        controls=oracle_controls(rows);write_json(output/'oracle-controls.json',controls)
        inputs=save_inputs(output);source_check=verify_inputs(output,inputs)
        planned_sources=planned_control_sources()
        order=source_publication_order();write_json(output/'source-publication-order.json',order)
        write_json(output/'planned-controlled-sources.json',planned_sources)
        result.update(source_inputs=inputs,source_check=source_check,metrics=metrics,source_publication_order=order,
            required_tool_source_snapshot={name:row for name,row in inputs.items() if name.startswith('tools/')},
            oracle_control_rejections=controls['rejection_count'],entry_current_source_AST_reparse_required=True,
            component_graphs_loaded=0)
        record_progress(output,result,counts)
        retained_libraries={None:load_library(built['shared_library']['path'])}
        library_ids={None:built['shared_library']}
        for name in CONTROL_SPECS:
            control_dir=output/'controlled-graphs'/name
            control=build_variant(control_dir,name,built,native_id)
            result['compiled_control_graphs']+=1
            result['completed_control_source_pairs']+=control['completed_source_pairs']
            result['completed_control_compiler_invocations']+=control['completed_compiler_invocations']
            result['control_reports'][name]=identity(control_dir/'report.json')
            record_progress(output,result,counts)
            retained_libraries[name]=load_library(control['shared_library']['path'])
            library_ids[name]=control['shared_library']
        result['component_graphs_loaded']=len(retained_libraries)
        result['export_addresses']={('original' if name is None else name):loaded[3]
            for name,loaded in retained_libraries.items()}
        assert result['component_graphs_loaded']==13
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
                            root.refresh_request(payload[:64])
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
                    print(json.dumps(dict(phase='wait4-step-host',attempts=counts['attempts'],returns=counts['returns'],
                        raw_records=counts['raw_records'],verified=counts['verified'],planned=len(rows)),sort_keys=True),flush=True)
        assert counts['attempts']==counts['returns']==counts['raw_records']==counts['verified']==len(rows)==888
        assert (counts['baseline'],counts['provider_witnesses'],counts['caller_controls'],counts['source_checks'])==(861,18,9,1776)
        result['observations']=collect_observation_summary(rows,proofs,history)
        assert verify_inputs(output,inputs)==source_check
        native.verify(built);assert identity(native_id['path'])==native_id
        for loaded in retained_libraries.values():loaded[2]()
        counts['state']='ALL_ENTRIES_VERIFIED'
        result.update(status='OBSERVED_PENDING_REPLAY',complete_loaded_text_checked_before_and_after_each_entry=True,
            complete_current_source_checks_before_and_after_each_entry=True,
            entry_current_source_ast_parses=2*counts['source_checks'],transitive_dependency_AST_parse_count_measured=False,
            host_qualified=False)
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
    assert seed==hashlib.sha256(SEED_DOMAIN).digest()
    rows=campaign(seed);wanted=inventory(rows);metrics=verify_plan(rows)
    assert json.loads((output/'case-inventory.json').read_bytes())==wanted
    assert metrics==report['metrics']
    controls=oracle_controls(rows)
    assert json.loads((output/'oracle-controls.json').read_bytes())==controls
    assert controls['rejection_count']==report['oracle_control_rejections']==1680
    planned_sources=planned_control_sources()
    order=source_publication_order()
    assert report['source_publication_order']==order==json.loads((output/'source-publication-order.json').read_bytes())
    assert report['required_tool_source_snapshot']=={
        name:row for name,row in report['source_inputs'].items() if name.startswith('tools/')}
    assert json.loads((output/'planned-controlled-sources.json').read_bytes())==planned_sources
    assert set(report['control_reports'])==set(planned_sources)
    libraries={None:built['shared_library']}
    for name,control_id in report['control_reports'].items():
        path=output/'controlled-graphs'/name/'report.json'
        assert identity(path)==control_id
        control=json.loads(path.read_bytes());verify_variant(control,built,native_id)
        assert control['name']==name and identity(path)==control_id
        libraries[name]=control['shared_library']
    assert report['compiled_control_graphs']==12 and report['completed_control_compiler_invocations']==30
    assert report['completed_control_source_pairs']==15
    assert report['component_graphs_loaded']==len(libraries)==13
    assert set(report['export_addresses'])=={'original'}|set(CONTROL_SPECS)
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
    assert (counts['attempts'],counts['returns'],counts['raw_records'],counts['verified'])==(888,)*4
    assert (counts['baseline'],counts['provider_witnesses'],counts['caller_controls'],counts['source_checks'])==(861,18,9,1776)
    mapping=dict(native_entry_attempts='attempts',native_entry_returns='returns',raw_observation_records='raw_records',
        verified_entries='verified',baseline_entries='baseline',provider_witness_entries='provider_witnesses',
        rejected_caller_control_entries='caller_controls',entry_source_checks='source_checks')
    for field,key in mapping.items():assert report[field]==counts[key]
    assert report['entry_current_source_ast_parses']==3552
    assert report['transitive_dependency_AST_parse_count_measured'] is False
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
