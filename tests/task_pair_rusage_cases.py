#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Fixed ordinary task-pair histories and explicit provider refusal controls."""
from __future__ import annotations
import hashlib,itertools,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'tests'))
import task_pair_rusage_oracle as oracle
word,put,words=oracle.word,oracle.put,oracle.words
MASK=(1<<64)-1
SEED=bytes.fromhex('8a1b20261220'*5+'0001')

def pattern(name,size):return hashlib.shake_256(SEED+name.encode()).digest(size)
def changed(raw,at,value):
    result=bytearray(raw);put(result,at,value);return bytes(result)

def inputs(profile=0):
    if profile==0:
        parent=oracle.usage.Values(12,utime_ns=1000000001,minflt=7,maxrss_pages=11).bytes()
        child=oracle.usage.Values(12,utime_ns=2345678910,stime_ns=987654321,minflt=3,maxrss_pages=13,nvcsw=5).bytes()
    else:
        parent=oracle.usage.Values(12,**{name:MASK for name in oracle.usage.VALUE_FIELDS}).bytes()
        child=oracle.usage.Values(12,**{name:(1<<63)+1000001 for name in oracle.usage.VALUE_FIELDS}).bytes()
    config=words(0x3130435054414948,1,17,0x8000000000000011,29,0x900000000000001d,
        0x1000,0x2000,0x602000,0x603000,0x400000,0x401000,0x600000,0x600100,0x400000,0x600000)+parent+child
    frames=[]
    for slot in (0,1):
        frame=bytearray(pattern('initial-frame-'+str(slot),160))
        for at,value in ((120,0x400000+0x1000*slot),(128,0x33),(136,514),(144,0x602000+0x1000*slot),(152,0x3b)):
            put(frame,at,value)
        frames.append(bytes(frame))
    return config,b''.join(frames)

def raw_frame(authority,number=39,*,pid=MASK,options=0,status=0x600100,rusage=0x600200,slot=None,code=37):
    slot=word(authority,24) if slot is None else slot
    assert slot in (0,1)
    raw=bytearray(authority[320+160*slot:480+160*slot])
    for at,value in ((112,number),(64,code if number in (60,231) else pid),(72,status),
                     (96,options),(40,rusage),(104,word(raw,120)),(32,word(raw,136))):put(raw,at,value)
    return bytes(raw)

def case(name,entry,bodies,*,lengths=None,control=None,category='ordinary',root_ids=None):
    sizes=oracle.SIZES[entry];lengths=tuple(sizes if lengths is None else lengths)
    raw=[]
    for index,(body,size,length) in enumerate(zip(bodies,sizes,lengths,strict=True)):
        extent=max(size,length)+16
        assert len(body)>=size
        raw.append(body+pattern(name+f'/tail-{index}',extent-len(body)) if len(body)<extent else body)
    return dict(name=name,entry=entry,before=tuple(raw),lengths=lengths,control=control,category=category,
        root_ids=root_ids or [name+f'/root-{i}' for i in range(len(sizes))])

def predict(row):return oracle.prediction(row['entry'],row['before'],row['lengths'],row['control'])

def campaign():
    rows=[]
    def add(row):
        rows.append(row);return predict(row)
    for before,exact,kind,status,rusage,profile in itertools.product((0,1),(0,1),(60,231),(0,0x600100),(0,0x600200),(0,1)):
        prefix=f'history/{before}-{exact}-{kind}-{status:x}-{rusage:x}-{profile}'
        config,frames=inputs(profile);authority=bytes(1488)+pattern(prefix+'/scratch',8632-1488)
        page=pattern(prefix+'/page',4096)
        row=case(prefix+'/init','init',(config,frames,authority),category='complete-normal-history',
            root_ids=[prefix+'/config',prefix+'/frames',prefix+'/authority'])
        code,result,_=add(row);assert code==0;authority=result[2]
        counter=0
        def enter(label,number=39,entry='syscall',**kw):
            nonlocal authority,page,counter
            raw=raw_frame(authority,number,pid=29 if exact else MASK,status=status,rusage=rusage,
                slot=0 if label=='post-stop' else None,**kw)
            bodies=(raw,authority) if entry=='pit' else (raw,authority,page)
            ids=[prefix+'/'+label+'/raw',prefix+'/authority']+([] if entry=='pit' else [prefix+'/page'])
            row=case(prefix+'/'+label,entry,bodies,category='complete-normal-history',root_ids=ids)
            code,result,detail=add(row);authority=result[1]
            if entry=='syscall':page=result[2]
            counter+=1;return code,detail
        assert enter('nohang',61,options=1)[0]==0
        assert enter('irq',entry='pit')[0]==1
        if before:
            assert enter('yield',24)[0]==0
            assert enter('wait',61)[0]==1
        code,detail=enter('child-exit',kind,code=MASK if profile else 37)
        assert code==0 and detail['terminal_collected']==bool(before)
        if not before:
            code,detail=enter('wait',61);assert code==0 and detail['terminal_collected']
        cumulative=authority[1280:1368];collected_page=page
        code,detail=enter('repeat',61);assert code==0 and not detail['terminal_collected']
        assert authority[1280:1368]==cumulative and page==collected_page
        assert enter('identity',39)[0]==0
        assert enter('parent-exit',60)[0]==2
        assert enter('post-stop',39)[0]==oracle.BAD
    config,frames=inputs();live=oracle.initial_authority(config,frames);page=pattern('base/page',4096)
    _,child,_,_=oracle.transition(1,raw_frame(live),live,page)
    _,zombie,_,_=oracle.transition(0,raw_frame(child,60),child,page)
    _,waiting,_,_=oracle.transition(0,raw_frame(live,61),live,page)
    assert word(zombie,296)==4 and word(waiting,232)==3 and word(waiting,24)==1
    for at in range(0,128,8):
        for value in (0,1,1<<32,MASK):
            add(case(f'config/{at}/{value}','init',(changed(config,at,value),frames,bytes(8632)),category='boot-config-admission'))
    for slot in (0,1):
        for at in (120,128,136,144,152):
            for value in (0,1,1<<32,MASK):
                add(case(f'initial-frame/{slot}/{at}/{value}','init',
                    (config,changed(frames,slot*160+at,value),bytes(8632)),category='initial-frame-admission'))
    for at in (0,1272,1280,1360,1368,1448,1456,1480):
        add(case(f'nonzero-init/{at}','init',(config,frames,changed(bytes(8632),at,1)),category='zero-live-initialization'))
    for at in list(range(0,320,8))+list(range(640,768,8)):
        for bit in (0,32):
            authority=changed(live,at,word(live,at)^(1<<bit))
            add(case(f'authority/{at}/{bit}','syscall',(raw_frame(live),authority,page),category='exact-original-authority-admission'))
    raw=raw_frame(live)
    for at in range(0,160,8):
        for bit in (0,32):
            add(case(f'raw-frame/{at}/{bit}','syscall',(changed(raw,at,word(raw,at)^(1<<bit)),live,page),category='actual-frame-admission'))
    for at in (1464,1472,1480):
        for bit in range(64):
            authority=changed(zombie,at,word(zombie,at)^(1<<bit))
            add(case(f'terminal-binding/{at}/{bit}','syscall',(raw_frame(zombie,61),authority,page),category='complete-terminal-event-binding'))
    for value in (0,2,1<<32,(1<<32)+1,MASK):
        add(case(f'binding-version/{value}','syscall',(raw_frame(zombie,61),changed(zombie,1456,value),page),category='binding-version'))
    for at in range(1456,1488,8):
        for value in (1,1<<32,MASK):
            add(case(f'premature-binding/{at}/{value}','syscall',(raw_frame(live,61),changed(live,at,value),page),category='no-terminal-event-before-publication'))
    for at in (1280,1288,1368,1376):
        for value in (0,2,9,13,64,(1<<32)+12,MASK):
            add(case(f'resource-field/{at}/{value}','syscall',
                (raw_frame(zombie,61),changed(zombie,at,value),page),category='original-resource-validation'))
    for high,pid,options in itertools.product((0,1<<32,0xffffffff00000000),(MASK,29,30,0,0x80000000,0xfffffffe),(0,1,2,4,8)):
        raw=raw_frame(zombie,61,pid=high|(pid&0xffffffff),options=high|options)
        add(case(f'wait-arguments/{high}/{pid}/{options}','syscall',(raw,zombie,page),category='raw-wait-precedence-and-low32'))
    for address in (1,0x6000ff,0x600104,(1<<32)|0x600100,MASK):
        for resource in (0,0x600200):
            add(case(f'status-scope/{address}/{resource}','syscall',
                (raw_frame(zombie,61,status=address,rusage=resource),zombie,page),category='exact-owned-status-range'))
    for address in (1,0x600100,0x6001ff,0x600201,(1<<32)|0x600200,MASK):
        for status in (0,0x600100):
            add(case(f'rusage-scope/{address}/{status}','syscall',
                (raw_frame(zombie,61,status=status,rusage=address),zombie,page),category='exact-owned-rusage-range'))
    for options,pid in ((4,0x80000000),(0,0x80000000),(2,MASK),(0,0)):
        add(case(f'planner-before-pointer/{options}/{pid}','syscall',
            (raw_frame(zombie,61,pid=pid,options=options,status=1,rusage=1),zombie,page),category='planner-before-pointer-scope'))
    for slot,authority in ((0,live),(1,child)):
        for number in (39,186,110,98,0,MASK,(1<<32)|61):
            add(case(f'identity-route/{slot}/{number}','syscall',(raw_frame(authority,number),authority,page),category='preserved-identity-and-unsupported-routing'))
    bases={'init':(config,frames,bytes(8632)),'pit':(raw_frame(live),live),'syscall':(raw_frame(zombie,61),zombie,page)}
    for entry,bodies in bases.items():
        for index,size in enumerate(oracle.SIZES[entry]):
            for length in (0,size-1,size+1):
                lengths=list(oracle.SIZES[entry]);lengths[index]=length
                add(case(f'shape/{entry}/{index}/{length}',entry,bodies,lengths=lengths,category='complete-root-shapes'))
    controlled=[('init','init',(config,frames,bytes(8632))),
                ('nohang','syscall',(raw_frame(live,61,options=1),live,page)),
                ('immediate','syscall',(raw_frame(zombie,61),zombie,page)),
                ('waking','syscall',(raw_frame(waiting,231,code=MASK),waiting,page))]
    for control in oracle.CONTROL_NAMES:
        for label,entry,bodies in controlled:
            prefix=f'control/{control}/{label}'
            row=case(prefix,entry,bodies,control=control,category='explicit-provider-status-and-private-phase-controls')
            code,after,detail=add(row)
            authority_index=2 if entry=='init' else 1
            if code not in (0,1,2):
                assert after[authority_index][:1488]==row['before'][authority_index][:1488]
                if entry=='syscall':assert after[2]==row['before'][2]
            follow=case(prefix+'/production-reuse',entry,after,category='production-after-control-same-allocations',root_ids=row['root_ids'])
            add(follow)
    assert len({row['name'] for row in rows})==len(rows)
    return rows

if __name__=='__main__':
    import collections,json
    rows=campaign();print(json.dumps(dict(status='PURE_CAMPAIGN_COMPLETE',entries=len(rows),
        by_control=dict(collections.Counter(row['control'] or 'production' for row in rows)),
        by_entry=dict(collections.Counter(row['entry'] for row in rows)),subject_entries=0),sort_keys=True))
