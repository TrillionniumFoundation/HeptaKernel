#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent integer/byte model of the two-owner ordinary transaction.

Only existing independent provider models are imported. No author, compiler,
HIA parser, native implementation or build-support code is used here.
"""
from __future__ import annotations
import sys,tempfile
_SOURCE_CACHE=tempfile.TemporaryDirectory(prefix="heptakernel-cpu-clock-account-source-")
sys.pycache_prefix=_SOURCE_CACHE.name
sys.dont_write_bytecode=True
import task_cpu_clock_step_v1_oracle as step
import task_cpu_accounting_publish_v1_oracle as publication
cpu=step.cpu
clock=step.clock
accounting=publication.accounting
MAX=(1<<64)-1
pack=cpu.pack
words=cpu.words
changed=cpu.changed
SIZES={"account":(64,120,1880),"clock_init":(16,64,64),"cpu_init":(64,128),
       "accounting_init":(32,328),"accounting_publish":(208,328)}
BACKING={**SIZES,"cpu_init":(64,1880),"accounting_init":(32,1880),"accounting_publish":(208,1880)}
OFFSETS={"account":(0,0,0),"clock_init":(0,0,0),"cpu_init":(0,0),
         "accounting_init":(0,128),"accounting_publish":(0,128)}
PARAMETERS={"account":("readbuf","readbuf","mutbuf"),"clock_init":("readbuf","readbuf","mutbuf"),
            "cpu_init":("readbuf","mutbuf"),"accounting_init":("readbuf","mutbuf"),
            "accounting_publish":("readbuf","mutbuf")}
CONTROLS={"step-high-zero":("step",1<<32),"step-high-stale":("step",(1<<32)+8),
          "publication-high-zero":("publication",1<<32),
          "publication-high-exhausted":("publication",(1<<33)-75)}
SCRATCH=bytes((31+29*i)&255 for i in range(1424))

def workspace(state=None,account=None):
    state=cpu.owner() if state is None else state
    account=publication.owner() if account is None else account
    assert len(state)==128 and len(account)==328
    return state+account+SCRATCH

def packet(sample,work,phase=None,*,cpu_revision=None,accounting_revision=None):
    if accounting_revision is None:accounting_revision=words(work[128:192])[4]
    return step.packet(sample,work[:128],phase,cpu_revision)+pack([accounting_revision])

def base(*,now=165,target=1,state=None,account=None):
    work=workspace(state,account)
    sample=clock.sample(now,0,1000000,count=9)
    domain=clock.domain(sample,words(work[:128])[12])
    return domain,packet(sample,work,target),work

def predict(name,roots,declared=None,*,control_role=None,forced_success_status=0):
    roots=tuple(roots)
    assert name in SIZES and len(roots)==len(SIZES[name])
    declared=SIZES[name] if declared is None else tuple(declared)
    if declared!=SIZES[name]:return (MAX-21 if name.startswith("accounting_") else 1),roots
    assert tuple(map(len,roots))==BACKING[name]
    if name!="account":
        assert control_role is None and forced_success_status==0
        if name=="clock_init":return clock.predict("init",roots,declared)
        if name=="cpu_init":
            status,after=cpu.predict("init",(roots[0],roots[1][:128]),declared)
            return status,(roots[0],after[1]+roots[1][128:])
        function=accounting.initialize if name=="accounting_init" else accounting.publish
        status,after=function(roots[0],roots[1][128:456],declared)
        return status,(roots[0],roots[1][:128]+after+roots[1][456:])
    domain,request,before=roots
    work=bytearray(before)
    work[456:584]=before[:128]
    status,after=step.predict("step",(domain,request[:112],bytes(work[456:904])))
    work[456:904]=after[2]
    if status==0 and control_role=="step":
        assert 0<forced_success_status<=MAX
        status=forced_success_status
    if status:return status,(domain,request,bytes(work))
    work[904:1232]=before[128:456]
    state=bytes(work[456:584]);w=words(state)
    outgoing=pack([1,w[2],w[3],w[4],w[12],words(request)[14]])
    work[1832:1880]=outgoing
    status,after=publication.predict("publish",(outgoing,state,bytes(work[904:1832])))
    work[904:1832]=after[2]
    if status==0 and control_role=="publication":
        assert 0<forced_success_status<=MAX
        status=forced_success_status
    if status:return status,(domain,request,bytes(work))
    work[:128]=state
    work[128:456]=work[904:1232]
    return 0,(domain,request,bytes(work))

def cases():
    result=[]
    def add(label,roots,declared=None,status=None):
        declared=SIZES['account'] if declared is None else tuple(declared)
        code,after=predict('account',roots,declared)
        if status is not None:assert code==status,(label,code,status)
        if code:assert after[2][:456]==roots[2][:456]
        assert after[:2]==tuple(roots[:2])
        result.append(dict(label=label,entry='account',roots=tuple(roots),declared=declared,status=code))
    add('basic-kernel-user-both-owners',base(),status=0)
    for i,size in enumerate(SIZES['account']):
        for wrong in (0,1,size-1,size+1,(1<<32)+size,MAX):
            declared=list(SIZES['account']);declared[i]=wrong
            add(f'shape-{i}-{wrong}',base(),declared,status=1)
    # Every existing whole-step ordinary case with exact root lengths.
    for case in step.cases():
        if tuple(case['declared'])!=step.SIZES['step']:continue
        domain,request,oldwork=case['roots'];state=oldwork[:128];w=words(state)
        account=publication.owner(tid=w[2],incarnation=w[3])
        work=workspace(state,account)
        add('step-'+case['label'],(domain,request+pack([7]),work),status=case['status'])
    # Existing accounting and CPU/publication mutations are transported through
    # a zero-elapsed step. CPU revision max is handled by the earlier step.
    for case in publication.cases():
        if tuple(case['declared'])!=publication.SIZES['publish']:continue
        original,state,oldwork=case['roots'];q=words(original);w=words(state)
        if cpu.valid(w) and w[5]==5:state=changed(state,5,0);w=words(state)
        sample=clock.sample(w[6],0,1000000,count=MAX)
        domain=clock.domain(sample,q[4] or 1)
        request=sample+pack([q[0],q[1],q[2],q[3],w[5],0,q[5]])
        add('publication-'+case['label'],(domain,request,workspace(state,oldwork[:328])))
    state=cpu.owner(revision=MAX-1)
    add('CPU-max-minus-one-and-accounting-exhaustion-roll-back-both',
        base(state=state,account=publication.owner(revision=MAX)),status=MAX-74)
    add('both-independent-revisions-to-maximum',
        base(state=state,account=publication.owner(revision=MAX-1)),status=0)
    add('canonical-accounting-ahead-overwrites-without-monotonic-claim',base(),status=0)
    for total in (1<<63,MAX):
        state=cpu.owner(epoch=0,last=total,buckets=(total,0,0,0),phase=1)
        add(f'unsigned-user-ns-{total}-no-signed-projection-claim',base(now=total,target=0,state=state),status=0)
    add('EXITED-final-step-and-publication',base(target=5),status=0)
    domain,request,work=base()
    add('invalid-domain-precedes-noncanonical-both-owners',(bytes(64),request,workspace(bytes(128),bytes(328))),status=4)
    add('invalid-accounting-after-successful-private-CPU-step',(domain,request,workspace(account=bytes(328))),status=MAX-4)
    assert len({row['label'] for row in result})==len(result)
    assert {0,1,4,5,6,7,8,9,10,11,12,MAX-4,MAX-10,MAX-74}<={row['status'] for row in result}
    return result

def histories():
    plans=[]
    epoch=(1<<63)+317;clock_id=(1<<63)+9;inc=(1<<63)+5
    first=clock.sample(epoch,epoch,333333,count=1)
    initial=dict(domain=bytes(64),workspace=workspace(bytes(128),bytes(328)),
                 clock_config=clock.config(clock_id),first_sample=first,
                 cpu_config=cpu.config(now=0,clock=clock_id),
                 accounting_config=pack([1,37,inc,12]),accounting_request=bytes(208),packet=bytes(120))
    retained=dict(initial);events=[]
    def add(label,name,used,updates=None,want=0):
        updates={} if updates is None else updates
        assert not {'domain','workspace'}.intersection(updates)
        retained.update(updates)
        code,after=predict(name,tuple(retained[key] for key in used))
        assert code==want,(label,code,want)
        for key,raw in zip(used,after,strict=True):retained[key]=raw
        events.append((label,name,used,updates))
    add('original-clock-initializer','clock_init',('clock_config','first_sample','domain'))
    add('original-CPU-initializer-into-public-prefix','cpu_init',('cpu_config','workspace'))
    add('original-accounting-initializer-into-public-subview','accounting_init',('accounting_config','workspace'))
    def seed_resources(label):
        old=retained['workspace'][128:456];header=words(old[:64]);ow=words(old[64:152])
        own=pack(ow[:4]+[303,404,505,606,707,808,909])
        children=pack([1,header[5],MAX-13,(1<<63)+17,(1<<32)+19,23,29,31,37,41,43])
        q=publication.publication_request(old,own=own,children=children)
        add(label,'accounting_publish',('accounting_request','workspace'),{'accounting_request':q})
    seed_resources('original-accounting-resource-publication')
    previous=None
    def transaction(label,cycles,count,target,kind='fresh',want=0):
        nonlocal previous
        sample=clock.sample(epoch+cycles,epoch,333333,count=count)
        q=previous if kind=='previous' else packet(sample,retained['workspace'],target)
        assert q is not None
        if kind=='stale-accounting':q=changed(q,14,words(q)[14]-1)
        add(label,'account',('domain','packet','workspace'),{'packet':q},want)
        previous=q
    transaction('enter-user-equal-ns',1,2,1)
    before=retained['workspace'][:456]
    transaction('refuse-accounting-after-private-CPU-step',5,8,3,'stale-accounting',MAX-10)
    assert retained['workspace'][:456]==before
    transaction('retry-same-sample-both-public-revisions',5,8,3)
    transaction('older-cycles-and-count-same-floor',4,3,3)
    transaction('return-user',6,9,1)
    transaction('same-sample-fresh-revisions',6,9,1)
    transaction('refuse-same-packet-stale-revisions',6,9,1,'previous',8)
    transaction('refuse-backwards-nanoseconds',0,1,1,want=10)
    transaction('enter-kernel',9,10,0)
    seed_resources('original-accounting-resource-refresh-retains-CPU')
    transaction('leave-CPU',12,11,4)
    transaction('resume-kernel',15,12,0)
    transaction('exit-and-publish-final-snapshot',18,13,5)
    transaction('refuse-after-exit',19,14,0,want=9)
    add('refuse-original-CPU-reinitialization','cpu_init',('cpu_config','workspace'),want=3)
    add('refuse-original-accounting-reinitialization','accounting_init',('accounting_config','workspace'),want=MAX-113)
    plans.append(dict(name='original-initializers-retained-two-owner-lifecycle',initial=initial,steps=events,
                      final_roots={key:retained[key] for key in ('domain','workspace')}))
    # Supplied canonical boundary state; explicitly not manufactured by re-init.
    state=cpu.owner(epoch=0,last=MAX-1,buckets=(0,MAX-1,0,0),revision=MAX-1,clock=MAX)
    work=workspace(state,publication.owner(revision=MAX-1,own=[0,MAX-1,303,404,505,606,707,808,909]))
    sample=clock.sample(MAX,0,1000000,count=MAX)
    initial=dict(domain=clock.domain(sample,MAX),workspace=work,packet=packet(sample,work,0))
    retained=dict(initial);events=[]
    add('both-revisions-to-maximum','account',('domain','packet','workspace'))
    q=packet(sample,retained['workspace'],0)
    add('refuse-exhausted-CPU-revision','account',('domain','packet','workspace'),{'packet':q},11)
    plans.append(dict(name='supplied-upper-bound-two-owner-history',initial=initial,steps=events,
                      final_roots={key:retained[key] for key in ('domain','workspace')}))
    return plans

def controls():
    result=[]
    for name,(role,status) in CONTROLS.items():
        roots=base();code,after=predict('account',roots,control_role=role,forced_success_status=status)
        assert code==status and after[2][:456]==roots[2][:456]
        assert after[2][456:584]!=roots[2][:128]
        if role=='publication':assert after[2][904:1232]!=roots[2][128:456]
        result.append(dict(name=name,control_role=role,forced_success_status=status,roots=roots,declared=SIZES['account']))
    return result

if __name__=='__main__':
    import json
    print(json.dumps(dict(status='ORACLE_PASS',cases=len(cases()),histories=len(histories()),controls=len(controls()),native_calls=0)))
