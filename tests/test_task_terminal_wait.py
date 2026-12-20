#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Normal owned-buffer terminal/wait qualification; no task or fault execution."""
from __future__ import annotations
import argparse,ast,ctypes as C,gzip,hashlib,json,re,secrets,shutil,struct,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('Terminal/wait host qualification requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import task_terminal_wait_build_support as native
sha,identity,elf=native.sha,native.identity,native.elf
MASK=(1<<64)-1;MAGIC=0x3130304c54414948;READY=0x3130505754414948;GUARD=64
SIZES={'publish':(64,128,32),'prepare':(64,128,288),
    'validate':(64,128,288),'consume':(288,128,32)}
EXPORTS={
    'publish':'native_task_normal_terminal_publish',
    'prepare':'native_task_wait_plan',
    'validate':'native_task_wait_plan_validate',
    'consume':'native_task_wait_consume'}
assert tuple(EXPORTS)==tuple(SIZES)
assert tuple(EXPORTS.values())==native.ORIGINAL_EXPORTS
SCHEMA='heptakernel.task-terminal-wait-host.v1'

def word(raw,at):return struct.unpack_from('<Q',raw,at)[0]
def put(raw,at,value):struct.pack_into('<Q',raw,at,value&MASK)
def words(*values):return struct.pack('<'+'Q'*len(values),*(v&MASK for v in values))
def changed(raw,at,value):
    answer=bytearray(raw);put(answer,at,value);return bytes(answer)
def toggled(raw,at,mask=1):
    answer=bytearray(raw);answer[at]^=mask;return bytes(answer)
def pattern(seed,name,size):return hashlib.shake_256(seed+name.encode()).digest(size)

def ledger(state=1,*,epoch=10,parent=17,child=29,parent_inc=0x100000001,
           child_inc=0x8000000000000001,status=0xff00,kind=60,event=None,consumed=None):
    assert state in range(4)
    row=[MAGIC,1,epoch,parent,parent_inc,parent,0,0,0,0,0,0,0,0,0,0]
    if state:
        row[6:11]=[child,child_inc,parent,parent_inc,state];row[14]=child
    if state>=2:
        row[11]=status;row[12]=event if event is not None else epoch-1
        row[13]=(consumed if consumed is not None else epoch) if state==3 else 0
        row[15]=kind
    raw=words(*row);assert canonical(raw);return raw

def canonical(raw):
    if len(raw)!=128:return False
    m,v,e,p,pi,pt,c,ci,cp,cpi,s,status,event,consumed,ct,kind=struct.unpack('<16Q',raw)
    if not(m==MAGIC and v==1 and e>0 and 1<=p<=0x7fffffff and pi>0 and pt==p and s<=3):
        return False
    if s==0:return raw[48:]==bytes(80)
    if not(1<=c<=0x7fffffff and c!=p and ci>0 and cp==p and cpi==pi and ct==c):
        return False
    if s==1:return (status,event,consumed,kind)==(0,0,0,0)
    if status&~0xff00 or not(0<event<=e) or kind not in (60,231):return False
    return consumed==0 if s==2 else event<consumed<=e

def publish_q(live,*,code=255,kind=60):
    return words(1,kind,word(live,16),word(live,48),word(live,56),word(live,24),word(live,32),code)
def wait_q(live,*,selector=0,pid=None,options=0):
    if pid is None:pid=0 if selector==0 else (word(live,48) or 29)
    return words(1,word(live,16),word(live,24),word(live,32),selector,pid,options,0)

def publish_check(q,live):
    version,kind,epoch,child,inc,parent,parent_inc,code=struct.unpack('<8Q',q)
    if version!=1:return -22
    if kind not in (60,231):return -95
    if not canonical(live):return -5
    if (epoch,child,inc,parent,parent_inc)!=tuple(word(live,a) for a in (16,48,56,24,32)):return -11
    if word(live,80)!=1:return -114
    if epoch==MASK:return -75
    return 0

def disposition(q,live):
    state=word(live,80)
    if state in (0,3) or (word(q,32)==1 and word(q,40)!=word(live,48)):return 2
    if state==2:return 3
    return 1 if word(q,48)==1 else 0

def wait_check(q,live):
    version,epoch,parent,inc,selector,pid,options,reserved=struct.unpack('<8Q',q)
    if version!=1 or reserved!=0:return -22
    if not((selector==0 and pid==0) or (selector==1 and 1<=pid<=0x7fffffff)):return -22
    if options not in (0,1):return -95
    if not canonical(live):return -5
    if (epoch,parent,inc)!=tuple(word(live,a) for a in (16,24,32)):return -11
    if disposition(q,live)==3 and epoch==MASK:return -75
    return 0

def plan_bytes(q,live):
    assert wait_check(q,live)==0
    d=disposition(q,live);result=word(live,48) if d==3 else (-10 if d==2 else 0)
    status=word(live,88) if d==3 else 0
    return words(READY,1,64,128,288,d,result,status)+q+live+words(d==3,d!=0,d==3,0)

def plan_check(q,live,plan):
    status=wait_check(q,live)
    if status:return status
    return 0 if plan==plan_bytes(q,live) else -5

def prediction(entry,before,lengths):
    sizes=SIZES[entry]
    assert len(before)==len(lengths)==3
    assert all(len(raw)>=max(size,length) and length>=0
        for raw,size,length in zip(before,sizes,lengths,strict=True))
    info=dict(operation=entry,logical_event_published=False,logical_event_consumed=False,
        disposition=None,return_result_present=False,wait_status_present=False)
    if tuple(lengths)!=sizes:return (-22)&MASK,tuple(before),dict(info,shape_refusal=True)
    q_or_plan,live,output=(raw[:size] for raw,size in zip(before,sizes,strict=True))
    if entry=='publish':
        status=publish_check(q_or_plan,live)
        if status:return status&MASK,tuple(before),info
        next_epoch=word(live,16)+1;code=(word(q_or_plan,56)&255)<<8
        new=bytearray(live)
        for at,value in ((88,code),(96,next_epoch),(104,0),(120,word(q_or_plan,8)),(80,2),(16,next_epoch)):
            put(new,at,value)
        reply=words(word(live,48),code,next_epoch,word(q_or_plan,8))
        return 0,(before[0],bytes(new)+before[1][128:],reply+before[2][32:]),dict(info,logical_event_published=True)
    if entry in ('prepare','validate'):
        status=wait_check(q_or_plan,live)
        if status:return status&MASK,tuple(before),info
        plan=plan_bytes(q_or_plan,live);d=word(plan,40)
        info.update(disposition=d,return_result_present=bool(word(plan,264)),wait_status_present=bool(word(plan,272)))
        if entry=='prepare':return 0,(before[0],before[1],plan+before[2][288:]),info
        return (0 if output==plan else (-5)&MASK),tuple(before),info
    plan=q_or_plan;q=plan[64:128]
    status=plan_check(q,live,plan)
    if status:return status&MASK,tuple(before),info
    d=word(plan,40);new=bytearray(live)
    if d==3:
        next_epoch=word(live,16)+1
        for at,value in ((104,next_epoch),(80,3),(16,next_epoch)):put(new,at,value)
    reply=words(d,word(plan,48),word(plan,56),word(plan,272))
    info.update(disposition=d,logical_event_consumed=d==3,
        return_result_present=bool(word(plan,264)),wait_status_present=bool(word(plan,272)))
    return 0,(before[0],bytes(new)+before[1][128:],reply+before[2][32:]),info

def original_cases(seed):
    rows=[]
    def add(name,entry,bodies,*,lengths=None,reuse=None,category='ordinary'):
        sizes=SIZES[entry];lengths=tuple(sizes if lengths is None else lengths)
        before=[]
        for i,(raw,size,length) in enumerate(zip(bodies,sizes,lengths,strict=True)):
            raw=bytes(raw)
            assert len(raw)>=size
            if len(raw)==size:raw+=pattern(seed,name+f'/tail{i}',16)
            if len(raw)<length:raw+=pattern(seed,name+f'/extent{i}',length-len(raw))
            before.append(raw)
        row=dict(name=name,entry=entry,before=tuple(before),lengths=lengths,
            kind='original',expected_difference=False,control=None,reuse=reuse or {},category=category)
        assert name not in {r['name'] for r in rows}
        rows.append(row);return row
    def dirty(name,n):return pattern(seed,name,n)
    def after(row):return prediction(row['entry'],row['before'],row['lengths'])[1]
    for kind in (60,231):
        for code in range(256):
            live=ledger();q=publish_q(live,code=code,kind=kind)
            add(f'exit/{kind}/{code}','publish',(q,live,dirty('exit-reply',32)),category='all-low8')
        for bit in range(64):
            code=(1<<bit)|0xa5
            live=ledger();add(f'full-code/{kind}/{bit}','publish',
                (publish_q(live,code=code,kind=kind),live,dirty('full-reply',32)),category='full-u64')
    for state in range(4):
        for selector in range(3):
            for options in (0,1):
                for epoch in (10,MASK):
                    live=ledger(state,epoch=epoch)
                    q=wait_q(live,selector=int(selector>0),
                        pid=None if selector<2 else 31,options=options)
                    name=f'decision/{state}/{selector}/{options}/{epoch}'
                    p=add(name+'/prepare','prepare',(q,live,dirty(name,288)),category='decision-matrix')
                    status,payloads,_=prediction(p['entry'],p['before'],p['lengths'])
                    if not status:
                        add(name+'/validate','validate',payloads,category='decision-matrix')
                        add(name+'/consume','consume',(payloads[2],payloads[1],dirty(name+'/reply',32)),category='decision-matrix')
    for status in range(256):
        live=ledger(2,status=status<<8,kind=60 if status%2 else 231)
        q=wait_q(live,selector=status%2,options=(status>>1)&1);plan=plan_bytes(q,live)
        add(f'status/{status}/prepare','prepare',(q,live,dirty(f'status{status}',288)),category='all-wait-statuses')
        add(f'status/{status}/validate','validate',(q,live,plan),category='all-wait-statuses')
        add(f'status/{status}/consume','consume',(plan,live,dirty(f'status-reply{status}',32)),category='all-wait-statuses')
    live=ledger();event=ledger(2);q=wait_q(event);plan=plan_bytes(q,event)
    for byte in range(288):
        for bit in (1,128):
            corrupted=toggled(plan,byte,bit)
            add(f'plan-bytes/{byte}/{bit}/validate','validate',(q,event,corrupted),category='complete-plan-freshness')
            add(f'plan-bytes/{byte}/{bit}/consume','consume',(corrupted,event,dirty('plan-bad-reply',32)),category='complete-plan-freshness')
    for byte in range(128):
        for bit in (1,128):
            bad_live=toggled(live,byte,bit);bad_event=toggled(event,byte,bit)
            add(f'ledger-bytes/{byte}/{bit}/publish','publish',
                (publish_q(live),bad_live,dirty('ledger-publish',32)),category='complete-current-ledger')
            add(f'ledger-bytes/{byte}/{bit}/prepare','prepare',
                (q,bad_event,dirty('ledger-plan',288)),category='complete-current-ledger')
            add(f'ledger-bytes/{byte}/{bit}/validate','validate',(q,bad_event,plan),category='complete-current-ledger')
            add(f'ledger-bytes/{byte}/{bit}/consume','consume',
                (plan,bad_event,dirty('ledger-consume',32)),category='complete-current-ledger')
    for byte in range(64):
        for bit in (1,128):
            add(f'request-bytes/{byte}/{bit}/publish','publish',
                (toggled(publish_q(live),byte,bit),live,dirty('request-publish',32)),category='complete-request')
            bad_q=toggled(q,byte,bit)
            add(f'request-bytes/{byte}/{bit}/prepare','prepare',
                (bad_q,event,dirty('request-prepare',288)),category='complete-request')
            add(f'request-bytes/{byte}/{bit}/validate','validate',
                (bad_q,event,plan),category='complete-request')
    for entry,request,subject,offsets,size in (
        ('publish',publish_q(live),live,(16,24,32,40,48),32),
        ('prepare',q,event,(8,16,24),288)):
        for offset in offsets:
            for bit in range(64):
                altered=changed(request,offset,word(request,offset)^(1<<bit))
                add(f'handles/{entry}/{offset}/{bit}',entry,
                    (altered,subject,dirty('handle-output',size)),category='full-handle-freshness')
    base={'publish':(publish_q(live),live,dirty('shape-reply',32)),
        'prepare':(q,event,dirty('shape-plan',288)),'validate':(q,event,plan),
        'consume':(plan,event,dirty('shape-consume',32))}
    for entry,bodies in base.items():
        for root,size in enumerate(SIZES[entry]):
            for length in (0,1,size-1,size+1,size+8):
                lengths=list(SIZES[entry]);lengths[root]=length
                add(f'shape/{entry}/{root}/{length}',entry,bodies,lengths=lengths,category='shape')
        add(f'shape/{entry}/all',entry,bodies,lengths=(0,0,0),category='shape')
    for parent,child,pi,ci in ((1,0x7fffffff,1,MASK),(0x7fffffff,1,MASK,1),
            (17,29,1<<63,1<<32),(17,29,1<<32,1<<63)):
        for epoch in (1,MASK-1,MASK):
            subject=ledger(epoch=epoch,parent=parent,child=child,parent_inc=pi,child_inc=ci)
            add(f'identity/{parent}/{child}/{pi}/{ci}/{epoch}','publish',
                (publish_q(subject,code=MASK),subject,dirty('identity-reply',32)),category='identity-boundaries')
    for state in (0,2,3):
        subject=ledger(state)
        add(f'nonlive-publish/{state}','publish',
            (publish_q(subject),subject,dirty('nonlive',32)),category='nonlive-publication')
    malformed=toggled(event,0,1)
    priority=[
        ('publish','version-before-kind',changed(changed(publish_q(live),0,0),8,0),toggled(live,0,1),32),
        ('publish','kind-before-ledger',changed(publish_q(live),8,0),toggled(live,0,1),32),
        ('publish','ledger-before-handle',changed(publish_q(live),16,0),toggled(live,0,1),32),
        ('publish','stale-before-state',changed(publish_q(event),16,0),event,32),
        ('prepare','version-before-options',changed(changed(q,0,0),48,2),malformed,288),
        ('prepare','reserved-before-options',changed(changed(q,56,1),48,2),malformed,288),
        ('prepare','selector-before-options',changed(changed(q,32,2),48,2),malformed,288),
        ('prepare','options-before-ledger',changed(q,48,2),malformed,288),
        ('prepare','ledger-before-handle',changed(q,8,0),malformed,288)]
    for entry,name,request,subject,size in priority:
        add('precedence/'+entry+'/'+name,entry,(request,subject,dirty(name,size)),category='error-precedence')
    for options in (2,4,0x1000000,1<<32,(1<<32)|1,(MASK<<32)&MASK,MASK):
        add(f'raw-options/{options}','prepare',
            (changed(q,48,options),event,dirty('raw-options',288)),category='canonical-options-only')
    for mutate in (lambda p:changed(changed(p,0,0),64,0),
                   lambda p:changed(changed(p,0,0),112,2),
                   lambda p:changed(changed(p,0,0),72,0)):
        add(f'consume-precedence/{len(rows)}','consume',
            (mutate(plan),event,dirty('consume-precedence',32)),category='error-precedence')
    for kind in (60,231):
        for code in (0,1,7,127,128,255,0x100000001,MASK):
            for selector in (0,1):
                for options in (0,1):
                    stem=f'history/{kind}/{code}/{selector}/{options}'
                    subject=ledger();request=wait_q(subject,selector=selector,options=options)
                    p=add(stem+'/live-plan','prepare',(request,subject,dirty(stem,288)),category='real-root-history')
                    pb=after(p)
                    v=add(stem+'/live-validate','validate',pb,
                        reuse={'0':(p['name'],0),'1':(p['name'],1),'2':(p['name'],2)},category='real-root-history')
                    c=add(stem+'/live-result','consume',(pb[2],pb[1],dirty(stem+'/r0',32)),
                        reuse={'0':(v['name'],2),'1':(v['name'],1)},category='real-root-history');cb=after(c)
                    e=add(stem+'/publish','publish',(publish_q(cb[1][:128],code=code,kind=kind),cb[1],dirty(stem+'/r1',32)),
                        reuse={'1':(c['name'],1)},category='real-root-history');eb=after(e)
                    add(stem+'/stale-live-plan','validate',(pb[0],eb[1],pb[2]),
                        reuse={'0':(p['name'],0),'1':(e['name'],1),'2':(p['name'],2)},category='real-root-history')
                    q2=wait_q(eb[1][:128],selector=selector,options=options)
                    p2=add(stem+'/event-plan','prepare',(q2,eb[1],dirty(stem+'/event',288)),
                        reuse={'1':(e['name'],1)},category='real-root-history');b2=after(p2)
                    v2=add(stem+'/event-validate','validate',b2,
                        reuse={'0':(p2['name'],0),'1':(p2['name'],1),'2':(p2['name'],2)},category='real-root-history')
                    v3=add(stem+'/event-revalidate','validate',b2,
                        reuse={'0':(v2['name'],0),'1':(v2['name'],1),'2':(v2['name'],2)},category='real-root-history')
                    c2=add(stem+'/consume','consume',(b2[2],b2[1],dirty(stem+'/r2',32)),
                        reuse={'0':(v3['name'],2),'1':(v3['name'],1)},category='real-root-history');c2b=after(c2)
                    add(stem+'/stale-event-plan','validate',(b2[0],c2b[1],b2[2]),
                        reuse={'0':(p2['name'],0),'1':(c2['name'],1),'2':(p2['name'],2)},category='real-root-history')
                    add(stem+'/duplicate-consume','consume',c2b,
                        reuse={'0':(c2['name'],0),'1':(c2['name'],1),'2':(c2['name'],2)},category='real-root-history')
                    p3=add(stem+'/post-consumption-plan','prepare',
                        (wait_q(c2b[1][:128],selector=selector,options=options),c2b[1],dirty(stem+'/last',288)),
                        reuse={'1':(c2['name'],1)},category='real-root-history');b3=after(p3)
                    c3=add(stem+'/echild-result','consume',(b3[2],b3[1],dirty(stem+'/r3',32)),
                        reuse={'0':(p3['name'],2),'1':(p3['name'],1)},category='real-root-history')
                    add(stem+'/echild-revalidate','validate',b3,
                        reuse={'0':(p3['name'],0),'1':(c3['name'],1),'2':(p3['name'],2)},category='real-root-history')
    subject=ledger(epoch=MASK-1)
    p=add('exhaustion/publish-last','publish',
        (publish_q(subject,code=0,kind=231),subject,dirty('exhaustion-reply',32)),category='epoch-exhaustion')
    pb=after(p)
    add('exhaustion/retained-event','prepare',(wait_q(pb[1][:128]),pb[1],dirty('exhaustion-plan',288)),
        reuse={'1':(p['name'],1)},category='epoch-exhaustion')
    add('exhaustion/no-duplicate-publish','publish',(publish_q(pb[1][:128]),pb[1],pb[2]),
        reuse={'1':(p['name'],1),'2':(p['name'],2)},category='epoch-exhaustion')
    no_match=wait_q(pb[1][:128],selector=1,pid=31)
    add('exhaustion/nonconsuming-other-child','prepare',(no_match,pb[1],dirty('exhaustion-none',288)),
        reuse={'1':(p['name'],1)},category='epoch-exhaustion')
    return rows

CONTROL_ROWS=[
    ('exit-low8','native_task_normal_terminal_publish','v20:u64 = const() {"value":255}','v20:u64 = const() {"value":127}','publish'),
    ('exit-shift','native_task_normal_terminal_publish','v22:u64 = const() {"value":8}','v22:u64 = const() {"value":7}','publish'),
    ('publish-increment','native_task_normal_terminal_publish','v26:u64 = const() {"value":1}','v26:u64 = const() {"value":0}','publish'),
    ('publish-state','native_task_normal_terminal_publish','v41:u64 = const() {"value":2}','v41:u64 = const() {"value":1}','publish'),
    ('publish-event-epoch','native_task_normal_terminal_publish','call(publish_ledger,v34,v27)','call(publish_ledger,v34,v25)','publish'),
    ('publish-kind','native_task_normal_terminal_publish','call(publish_ledger,v39,v29)','call(publish_ledger,v39,v31)','publish'),
    ('publish-reply-status','native_task_normal_terminal_publish','call(publish_reply,v48,v23)','call(publish_reply,v48,v31)','publish'),
    ('publish-reply-epoch','native_task_normal_terminal_publish','call(publish_reply,v50,v27)','call(publish_reply,v50,v25)','publish'),
    ('publish-return','native_task_normal_terminal_publish','v54:u64 = const() {"value":0}','v54:u64 = const() {"value":1}','publish'),
    ('publish-headroom','tw_publish_check','v51:bool = compare.ne(v49,v50)','v51:bool = compare.eq(v49,v50)','publish'),
    ('publish-version','tw_publish_check','v3:u64 = const() {"value":1}','v3:u64 = const() {"value":2}','publish'),
    ('publish-kind231','tw_publish_check','v9:u64 = const() {"value":231}','v9:u64 = const() {"value":60}','publish231'),
    ('no-child-result','tw_wait_class','v29:u64 = const() {"value":2}','v29:u64 = const() {"value":0}','prepare-empty'),
    ('ready-child-result','tw_wait_class','v30:u64 = const() {"value":3}','v30:u64 = const() {"value":1}','prepare'),
    ('nohang-result','tw_wait_class','select(v25,v26,v27)','select(v25,v27,v26)','prepare-live'),
    ('any-selector','tw_wait_class','v17:bool = bool.or(v11,v16)','v17:bool = bool.and(v11,v16)','prepare'),
    ('ready-word','tw_plan_write','v62:u64 = const() {"value":3544421242746521928}','v62:u64 = const() {"value":3544421242746521929}','prepare'),
    ('result-present','tw_plan_write','v21:u64 = const() {"value":1}','v21:u64 = const() {"value":0}','prepare'),
    ('consume-present','tw_plan_write','v16:u64 = const() {"value":1}','v16:u64 = const() {"value":0}','prepare'),
    ('plan-wait-status','tw_plan_write','call(start_plan,v52,v15)','call(start_plan,v52,v11)','prepare'),
    ('request-snapshot','tw_plan_write','v29:u64 = const() {"value":64}','v29:u64 = const() {"value":48}','prepare'),
    ('ledger-snapshot','tw_plan_write','v33:u64 = const() {"value":128}','v33:u64 = const() {"value":120}','prepare'),
    ('reserved-plan-tail','tw_plan_write','v39:u64 = const() {"value":0}','v39:u64 = const() {"value":1}','prepare'),
    ('validate-ready','tw_plan_matches','v19:bool = compare.eq(v17,v18)','v19:bool = compare.ne(v17,v18)','validate'),
    ('validate-ledger-snapshot','tw_plan_matches','v87:bool = bool.and(v86,v61)','v87:bool = bool.and(v86,v86)','validate-ledger'),
    ('validate-request-snapshot','tw_plan_matches','v86:bool = bool.and(v85,v57)','v86:bool = bool.and(v85,v85)','validate-request'),
    ('validate-reserved-tail','tw_plan_matches','v91:bool = bool.and(v90,v84)','v91:bool = bool.and(v90,v90)','validate-tail'),
    ('validate-wait-status','tw_plan_matches','v53:bool = bool.and(v52,v44)','v53:bool = bool.and(v52,v52)','validate-status'),
    ('consume-increment','native_task_wait_consume','v24:u64 = const() {"value":1}','v24:u64 = const() {"value":0}','consume'),
    ('consumed-state','native_task_wait_consume','v28:u64 = const() {"value":3}','v28:u64 = const() {"value":2}','consume'),
    ('consumption-epoch','native_task_wait_consume','call(consume_ledger,v26,v25)','call(consume_ledger,v26,v23)','consume'),
    ('consume-status-present','native_task_wait_consume','call(reply_reply,v47,v46)','call(reply_reply,v47,v42)','consume')]

def changed_source(source,control):
    name,function,before,after,witness=control
    start=source.index(('fn '+function+'(').encode());end=source.index(b'\nend\n',start)+5
    body=source[start:end];before=before.encode();after=after.encode()
    assert body.count(before)==1,(name,'unique anchor')
    changed_body=body.replace(before,after,1);assert changed_body!=body
    return source[:start]+changed_body+source[end:]

def control_case(seed,control,kind):
    name,function,before,after,witness=control
    live=ledger();event=ledger(2)
    entry=witness.split('-')[0]
    if witness.startswith('publish'):
        entry='publish';q=publish_q(live,code=MASK,kind=231 if witness=='publish231' else 60)
        bodies=(q,live,pattern(seed,name+'/reply',32))
    elif witness.startswith('prepare'):
        subject=ledger(0) if witness=='prepare-empty' else (live if witness=='prepare-live' else event)
        bodies=(wait_q(subject,options=1),subject,pattern(seed,name+'/plan',288))
    elif witness.startswith('validate'):
        q=wait_q(event,options=1);plan=plan_bytes(q,event)
        if witness=='validate-ledger':plan=toggled(plan,128+56,1)
        elif witness=='validate-request':q=changed(q,48,0)
        elif witness=='validate-tail':plan=changed(plan,280,1)
        elif witness=='validate-status':plan=toggled(plan,56,1)
        bodies=(q,event,plan)
    else:
        q=wait_q(event,options=1);bodies=(plan_bytes(q,event),event,pattern(seed,name+'/reply',32))
    roots=tuple(raw+pattern(seed,name+f'/tail{i}',16) for i,raw in enumerate(bodies))
    return dict(name=('witness/' if kind=='original-witness' else 'control/')+name,
        entry=entry,before=roots,lengths=SIZES[entry],kind=kind,
        expected_difference=kind=='compiled-control',control=name,reuse={},category='source-control')

def campaign(seed):
    rows=original_cases(seed)
    rows.extend(control_case(seed,control,'original-witness') for control in CONTROL_ROWS)
    rows.extend(control_case(seed,control,'compiled-control') for control in CONTROL_ROWS)
    assert len({row['name'] for row in rows})==len(rows) and len(CONTROL_ROWS)==32
    return rows

def inventory_from_cases(rows):
    return [dict(name=r['name'],entry=r['entry'],kind=r['kind'],category=r['category'],
        control=r['control'],lengths=list(r['lengths']),expected_difference=r['expected_difference'],
        allocation_bytes=list(map(len,r['before'])),before_sha256=list(map(sha,r['before'])),
        reuse={key:list(value) for key,value in r['reuse'].items()}) for r in rows]

class Root:
    def __init__(self,raw):
        guarded=self.guarded(raw);self.owner=C.create_string_buffer(guarded,len(guarded))
        self.pointer=C.addressof(self.owner)+GUARD
    @staticmethod
    def guarded(raw):
        return b'\x69'*GUARD+bytes(raw)+b'\xb7'*GUARD
    def read(self):
        raw=self.owner.raw
        assert raw[:GUARD]==b'\x69'*GUARD and raw[-GUARD:]==b'\xb7'*GUARD
        return raw[GUARD:-GUARD]

def load_library(path):
    path=Path(path);raw=path.read_bytes();parsed=elf(raw);section=parsed['sections']['.text']
    library=C.CDLL(str(path));exports={}
    for key,name in EXPORTS.items():
        function=getattr(library,name)
        function.argtypes=[C.c_void_p,C.c_uint64]*3;function.restype=C.c_uint64
        exports[key]=function
    base=C.cast(exports['publish'],C.c_void_p).value-parsed['symbols'][native.EXPORT]['value']
    for key,name in EXPORTS.items():
        assert C.cast(exports[key],C.c_void_p).value==base+parsed['symbols'][name]['value']
    digest=sha(raw)
    def reread():
        assert sha(path.read_bytes())==digest
        assert C.string_at(base+section['address'],section['size'])==section['data']
    reread();return library,exports,reread

def source_paths():
    paths={*native.source_paths(),ROOT/'docs/native-task-terminal-wait-host.md',
        ROOT/'.github/workflows/native-hia-task-terminal-wait.yml'}
    pending=[Path(__file__).resolve()];seen=set()
    while pending:
        path=pending.pop().resolve()
        if path in seen:continue
        assert path.is_relative_to(ROOT) and path.is_file();seen.add(path)
        for node in ast.walk(ast.parse(path.read_bytes())):
            names=[]
            if isinstance(node,ast.Import):names=[item.name for item in node.names]
            elif isinstance(node,ast.ImportFrom) and node.module:
                names=[node.module,*(node.module+'.'+item.name for item in node.names)]
            for name in names:
                suffix=Path(*name.split('.')).with_suffix('.py')
                for candidate in (ROOT/suffix,ROOT/'tests'/suffix,ROOT/'tools'/suffix):
                    if candidate.is_file():pending.append(candidate)
    return sorted(paths|seen)

EXPECTED_KINDS={'original':5614,'original-witness':32,'compiled-control':32}
EXPECTED_ENTRIES={'publish':1469,'prepare':1124,'validate':1670,'consume':1415}
EXPECTED_CALLS=5678

def verify_saved(output):
    """Complete normal-return byte replay; adds zero native entries."""
    output=Path(output);seed=(output/'seed.bin').read_bytes();assert len(seed)==32
    cases=campaign(seed);inventory=inventory_from_cases(cases)
    assert json.loads((output/'case-inventory.json').read_bytes())==inventory
    wanted_by_name={row['name']:row for row in inventory}
    cases_by_name={row['name']:row for row in cases}
    retain={reference[0] for case in cases for reference in case['reuse'].values()}
    addresses={};terminal={};seen=set();counts={};entries=dict.fromkeys(SIZES,0)
    payload_bytes=guard_bytes=reused_roots=0
    with gzip.open(output/'calls.jsonl.gz','rt') as stream,(output/'attempts.jsonl').open() as journal:
        for line in stream:
            row=json.loads(line);name=row['name'];assert name not in seen;seen.add(name)
            wanted=wanted_by_name[name];case=cases_by_name[name]
            assert {key:row[key] for key in wanted}==wanted
            assert row['normal_return'] is True
            before_guarded=[bytes.fromhex(raw) for raw in row['before_guarded_hex']]
            after_guarded=[bytes.fromhex(raw) for raw in row['after_guarded_hex']]
            assert len(before_guarded)==len(after_guarded)==3
            for raw,size in zip(before_guarded+after_guarded,wanted['allocation_bytes']*2,strict=True):
                assert len(raw)==size+2*GUARD
                assert raw[:GUARD]==b'\x69'*GUARD and raw[-GUARD:]==b'\xb7'*GUARD
            before=tuple(raw[GUARD:-GUARD] for raw in before_guarded)
            after=tuple(raw[GUARD:-GUARD] for raw in after_guarded)
            assert before==case['before'] and list(map(sha,before))==wanted['before_sha256']
            code,bodies,info=prediction(case['entry'],before,case['lengths'])
            assert row['expected_result']==code and row['model_path']==info
            equal=row['actual']==code and after==bodies
            assert equal is not wanted['expected_difference'],name
            assert after[0]==before[0]
            if case['entry'] in ('prepare','validate'):assert after[1]==before[1]
            if case['entry']=='validate':assert after[2]==before[2]
            if case['kind']!='compiled-control' and row['actual']:assert after==before
            assert json.loads(next(journal))==dict(wanted,stage='before_call',expected_result=code)
            assert json.loads(next(journal))==dict(wanted,stage='returned',actual=row['actual'],
                after_guarded_sha256=list(map(sha,after_guarded)))
            ranges=row['allocation_ranges']
            assert ranges==sorted(ranges) and len(ranges)==3
            assert all(left[1]<=right[0] for left,right in zip(ranges,ranges[1:]))
            assert sorted([address-GUARD,address+size+GUARD] for address,size in
                zip(row['addresses'],wanted['allocation_bytes'],strict=True))==ranges
            for index,(previous,root) in case['reuse'].items():
                assert row['addresses'][int(index)]==addresses[previous][root]
                assert before[int(index)]==terminal[previous][root]
                reused_roots+=1
            if name in retain:addresses[name]=row['addresses'];terminal[name]=after
            counts[row['kind']]=counts.get(row['kind'],0)+1;entries[row['entry']]+=1
            payload_bytes+=sum(wanted['allocation_bytes']);guard_bytes+=6*GUARD
        assert next(journal,None) is None
    assert seen==set(wanted_by_name) and sum(counts.values())==len(cases)==EXPECTED_CALLS
    assert counts==EXPECTED_KINDS and entries==EXPECTED_ENTRIES
    assert (payload_bytes,guard_bytes,reused_roots)==(2576640,2180352,1924)
    return dict(status='PASS',complete_records=len(seen),kinds=counts,entries=entries,
        complete_owned_payload_bytes_replayed=payload_bytes,complete_guard_bytes_replayed=guard_bytes,
        complete_before_and_after_payload_bytes_replayed=2*payload_bytes,
        actual_roots_reused_without_host_reset=reused_roots,
        exact_seeded_inventory_replayed=True,complete_attempt_and_return_journal_replayed=True,
        all_readonly_roots_preserved=True,all_original_refusals_preserve_complete_roots=True,
        native_calls_added=0,guest_executions=0)

def prepare_only(output):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    seed=bytes(range(32));rows=campaign(seed);source=native.SOURCE.read_bytes()
    binding=native.source_binding();counts={};entries=dict.fromkeys(SIZES,0);results={}
    for case in rows:
        code,after,info=prediction(case['entry'],case['before'],case['lengths'])
        assert after[0]==case['before'][0]
        if case['entry'] in ('prepare','validate'):assert after[1]==case['before'][1]
        if case['entry']=='validate':assert after[2]==case['before'][2]
        if code:assert after==case['before']
        counts[case['kind']]=counts.get(case['kind'],0)+1;entries[case['entry']]+=1
        results[str(code)]=results.get(str(code),0)+1
    assert counts==EXPECTED_KINDS and entries==EXPECTED_ENTRIES and len(rows)==EXPECTED_CALLS
    for control in CONTROL_ROWS:
        changed=changed_source(source,control)
        assert changed!=source and changed.startswith(source.split(b'\n',1)[0])
    (output/'seed.bin').write_bytes(seed)
    native.write_json(output/'case-inventory.json',inventory_from_cases(rows))
    report=dict(schema='heptakernel.task-terminal-wait-prepared.v1',status='PREPARED',
        source_binding=binding,planned_owner_entries=EXPECTED_CALLS,planned_kinds=counts,planned_entries=entries,
        planned_source_controls=32,expected_model_results=results,
        all_declared_extents_fully_allocated=True,native_owner_calls=0,compiler_executions=0,
        privileged_executions=0,guest_executions=0,actual_task_terminations=0,actual_wait_syscalls=0,
        runtime_qualified=False,host_qualified=False,source_control_compilation_qualified=False,
        preparation_is_not_native_execution=True,full_linux_acceptance='HOLD',
        seed=identity(output/'seed.bin'),case_inventory=identity(output/'case-inventory.json'))
    native.write_json(output/'report.json',report)
    print(json.dumps({key:report[key] for key in
        ('status','planned_owner_entries','planned_kinds','planned_entries','native_owner_calls','host_qualified')}))

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--native-report',type=Path)
    parser.add_argument('--prepare-only',action='store_true')
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args()
    if args.prepare_only:
        assert args.native_report is None
        prepare_only(args.output);return
    assert args.native_report is not None,'normal native qualification requires --native-report'
    args.native_report=args.native_report.resolve();output=args.output.resolve()
    output.mkdir(parents=True,exist_ok=False)
    report=dict(schema=SCHEMA,status='FAIL',output=str(output),runtime_qualified=False,
        default_wait4_supported=False,actual_task_terminations=0,actual_wait_syscalls=0,
        actual_child_creations=0,actual_resource_reclamations=0,actual_user_copyouts=0,
        actual_scheduler_blocks_or_wakes=0,guest_executions=0,privileged_host_executions=0,
        deliberate_memory_faults=0,invalid_memory_probes=0,protected_memory_probes=0,
        machine_code_mutations=0,provider_entry_calls=0,linux_reference_calls=0,
        intermediate_publication_observed=False,concurrent_atomic_ownership_qualified=False,
        raw_wait4_argument_normalization_qualified=False,full_linux_acceptance='HOLD',
        attempted_calls=0,actual_calls=0,controls=[])
    trace=None
    def save():native.write_json(output/'report.json',report)
    try:
        assert C.sizeof(C.c_void_p)==C.sizeof(C.c_uint64)==8
        built=native.verify(json.loads(args.native_report.read_bytes()))
        report['native_report']=identity(args.native_report)
        inputs={str(path.relative_to(ROOT)):identity(path) for path in source_paths()}
        for name,row in inputs.items():
            target=output/'inputs'/name;target.parent.mkdir(parents=True,exist_ok=True)
            raw=(ROOT/name).read_bytes();assert sha(raw)==row['sha256'];target.write_bytes(raw)
        report['source_inputs']=inputs
        tools={}
        for name in ('ld','nm','objdump'):
            selected=shutil.which(name);assert selected is not None,name
            tools[name]=identity(Path(selected).resolve())
        tools['python']=identity(Path(sys.executable).resolve());report['tools']=tools
        source=native.SOURCE.read_bytes();seed=secrets.token_bytes(32);(output/'seed.bin').write_bytes(seed)
        cases=campaign(seed);assert len(cases)==EXPECTED_CALLS
        inventory=inventory_from_cases(cases);index={row['name']:row for row in inventory}
        native.write_json(output/'case-inventory.json',inventory)
        report['seed']=identity(output/'seed.bin');report['case_inventory']=identity(output/'case-inventory.json')
        library,functions,reread=load_library(built['shared_library']['path'])
        retained=[(library,reread)]
        trace=gzip.GzipFile(filename=str(output/'calls.jsonl.gz'),mode='wb',compresslevel=6,mtime=0)
        retain_roots={reference[0] for case in cases for reference in case['reuse'].values()}
        roots_by_name={};counts={};entries=dict.fromkeys(SIZES,0);categories={};normal_results={}
        shape_refusals=reused_roots=published=consumed=0
        def journal(row):
            with (output/'attempts.jsonl').open('a',encoding='utf-8') as stream:
                stream.write(json.dumps(row,sort_keys=True)+'\n')
        def execute(case,selected):
            nonlocal shape_refusals,reused_roots,published,consumed
            wanted=index[case['name']];before,lengths=case['before'],case['lengths']
            sizes=SIZES[case['entry']]
            assert all(len(raw)>=size and 0<=length<=len(raw)
                for raw,size,length in zip(before,sizes,lengths,strict=True))
            roots=[]
            for number,raw in enumerate(before):
                reference=case['reuse'].get(str(number))
                if reference is None:root=Root(raw)
                else:
                    root=roots_by_name[reference[0]][reference[1]]
                    assert root.read()==raw
                    reused_roots+=1
                roots.append(root)
            assert tuple(root.read() for root in roots)==before
            addresses=[root.pointer for root in roots]
            ranges=sorted([C.addressof(root.owner),C.addressof(root.owner)+len(root.owner)] for root in roots)
            assert all(left[1]<=right[0] for left,right in zip(ranges,ranges[1:]))
            expected,bodies,info=prediction(case['entry'],before,lengths)
            before_guarded=[root.owner.raw for root in roots]
            report['attempted_calls']+=1;journal(dict(wanted,stage='before_call',expected_result=expected))
            arguments=[value for root,length in zip(roots,lengths,strict=True) for value in (root.pointer,length)]
            actual=int(selected[case['entry']](*arguments));report['actual_calls']+=1
            after_guarded=[root.owner.raw for root in roots]
            journal(dict(wanted,stage='returned',actual=actual,after_guarded_sha256=list(map(sha,after_guarded))))
            trace.write((json.dumps(dict(wanted,actual=actual,expected_result=expected,model_path=info,
                normal_return=True,addresses=addresses,allocation_ranges=ranges,
                before_guarded_hex=[raw.hex() for raw in before_guarded],
                after_guarded_hex=[raw.hex() for raw in after_guarded]),sort_keys=True)+'\n').encode())
            trace.flush()
            after=tuple(root.read() for root in roots)
            equal=actual==expected and after==bodies
            assert equal is not wanted['expected_difference'],(case['name'],actual,expected,
                [sha(raw) for raw in after],[sha(raw) for raw in bodies])
            assert after[0]==before[0]
            if case['entry'] in ('prepare','validate'):assert after[1]==before[1]
            if case['entry']=='validate':assert after[2]==before[2]
            if case['kind']!='compiled-control':
                if actual:assert after==before
                if tuple(lengths)!=sizes:shape_refusals+=1
                published+=int(info['logical_event_published']);consumed+=int(info['logical_event_consumed'])
                normal_results[str(actual)]=normal_results.get(str(actual),0)+1
            if case['name'] in retain_roots:roots_by_name[case['name']]=roots
            counts[case['kind']]=counts.get(case['kind'],0)+1;entries[case['entry']]+=1
            categories[case['category']]=categories.get(case['category'],0)+1
            if report['actual_calls']%512==0:
                print(json.dumps(dict(stage='ordinary-campaign',normal_returns=report['actual_calls'])),flush=True);save()
            return dict(actual=actual,expected_result=expected,difference_observed=not equal,
                full_owned_root_bytes_compared=sum(map(len,after)),guard_bytes_compared=6*GUARD,
                normal_return=True,all_readonly_roots_preserved=True,model_path=info)
        for case in cases:
            if case['kind']!='compiled-control':execute(case,functions)
        by_name={row['name']:row for row in cases}
        for number,control in enumerate(CONTROL_ROWS):
            directory=output/f'source-control-{number:02d}';directory.mkdir()
            altered=changed_source(source,control)
            compiled=native.compile_source(directory,built['compilers']['disjoint']['path'],altered,name='control')
            native.inspect_object(compiled)
            admission=directory/'admission';admission.mkdir()
            graph=native.unified.admit_and_link(Path(built['compilers']['core']['path']),admission,
                [Path(compiled['path'])],exported=native.EXPORT,expected_object_sha256=[compiled['object_sha256']])
            gate=graph['prelink']
            assert (gate['objects'],gate['records'],gate['relocations'],gate['object_capacity'],gate['code'])==(1,5,0,24,0)
            assert gate['admitted_object_sha256']==[compiled['object_sha256']]
            assert gate['immutable_link_inputs'] is gate['complete_readonly_input_unchanged'] is True
            assert gate['linux_memfd_seals']==15
            linked=dict(graph=graph,library=identity(graph['linked']['path']),
                whole_text_binding=native.text_binding(compiled,graph['linked']['path']),
                gate_files={name:identity(admission/name) for name in
                    ('bundle.bin','gate-output.bin','gate-workspace.bin')})
            control_library,control_functions,control_readback=load_library(linked['library']['path'])
            retained.append((control_library,control_readback))
            observed=execute(by_name['control/'+control[0]],control_functions)
            assert observed['difference_observed'] is True
            report['controls'].append(dict(name=control[0],source_change=control,compiled=compiled,
                linked=linked,observation=observed,normal_return_only=True,providers=0))
            print(json.dumps(dict(stage='source-control',index=number,name=control[0],
                status='REJECTED_BY_ORACLE')),flush=True);save()
        trace.close();trace=None
        replay=verify_saved(output)
        assert report['attempted_calls']==report['actual_calls']==len(cases)==EXPECTED_CALLS
        assert replay['complete_records']==EXPECTED_CALLS
        assert replay['kinds']==counts==EXPECTED_KINDS and replay['entries']==entries==EXPECTED_ENTRIES
        assert replay['actual_roots_reused_without_host_reset']==reused_roots==1924
        assert shape_refusals==64 and len(report['controls'])==len(CONTROL_ROWS)==32
        native.verify(built);assert identity(args.native_report)==report['native_report']
        for library,reread in retained:reread()
        for row in report['controls']:
            compiled=row['compiled'];path=Path(compiled['path'])
            expected=changed_source(source,row['source_change'])
            assert path.with_suffix('.hepta').read_bytes()==expected
            assert compiled['source_sha256']==sha(expected)
            assert compiled['compiler_sha256']==built['compilers']['disjoint']['sha256']
            assert compiled['empty_PATH_identical_compiles']==2
            native.inspect_object(compiled)
            for generation in range(2):
                assert path.with_name(f'{path.stem}.compile-{generation}.stdout').read_bytes()==path.read_bytes()
                assert path.with_name(f'{path.stem}.compile-{generation}.stderr').read_bytes()==b''
            linked=row['linked'];assert identity(linked['library']['path'])==linked['library']
            assert linked['whole_text_binding']==native.text_binding(compiled,linked['library']['path'])
            for name,field in (('bundle.bin','input_sha256'),('gate-output.bin','output_sha256'),('gate-workspace.bin','workspace_sha256')):
                item=linked['gate_files'][name]
                assert identity(item['path'])==item and item['sha256']==linked['graph']['prelink'][field]
        assert set(inputs)=={str(path.relative_to(ROOT)) for path in source_paths()}
        for name,row in inputs.items():
            assert identity(ROOT/name)==row and sha((output/'inputs'/name).read_bytes())==row['sha256']
        for row in tools.values():assert identity(row['path'])==row
        report.update(status='PASS',host_qualified=True,actual_owner_entry_calls=EXPECTED_CALLS,
            original_owner_entry_calls=EXPECTED_KINDS['original']+EXPECTED_KINDS['original-witness'],
            compiled_control_entry_calls=32,normal_return_calls=EXPECTED_CALLS,
            original_case_kinds=counts,entry_counts=entries,case_categories=categories,
            observed_original_result_counts=normal_results,original_shape_refusals=shape_refusals,
            observed_logical_event_publications=published,observed_logical_event_consumptions=consumed,
            actual_roots_reused_without_host_reset=reused_roots,
            complete_readback=replay,all_allocations_and_guards_compared=True,
            all_declared_extents_fully_allocated=True,all_sources_tools_and_native_inputs_reread=True,
            original_export_names=list(native.ORIGINAL_EXPORTS),observe_entry_calls=0,
            original_graph=dict(objects=1,records=5,relocations=0,object_capacity=24,
                original_object_sha256=built['caller']['object_sha256']),
            every_control_uses_original_profile_and_gate=True,complete_native_text_reread=True,
            independent_model_replay_native_calls=0,
            trace=identity(output/'calls.jsonl.gz'),attempt_journal=identity(output/'attempts.jsonl'))
        save()
        print(json.dumps({key:report[key] for key in ('status','actual_owner_entry_calls',
            'original_owner_entry_calls','compiled_control_entry_calls','entry_counts',
            'actual_roots_reused_without_host_reset','original_shape_refusals','runtime_qualified')}),flush=True)
    except BaseException as error:
        report.update(status='FAIL',error=repr(error));save();raise
    finally:
        if trace is not None:trace.close()
        save()
if __name__=='__main__':main()
