#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent bytes/integer composition oracle; no author or native imports."""
from __future__ import annotations
import random,struct
import task_cpu_intervals_v1_oracle as cpu
import task_accounting_owner_oracle as accounting
MAX=(1<<64)-1
NAMES=("publish","cpu_init","cpu_update","accounting_init","accounting_publish")
SIZES={"publish":(48,128,928),"cpu_init":(64,128),"cpu_update":(64,128),
       "accounting_init":(32,328),"accounting_publish":(208,328)}
BACKING={"publish":(48,128,928),"cpu_init":(64,128),"cpu_update":(64,128),
         "accounting_init":(32,928),"accounting_publish":(208,928)}
PARAMETERS={"publish":("readbuf","readbuf","mutbuf"),
            "cpu_init":("readbuf","mutbuf"),"cpu_update":("readbuf","mutbuf"),
            "accounting_init":("readbuf","mutbuf"),"accounting_publish":("readbuf","mutbuf")}
CONTROLS={"cpu-high-zero":("cpu",1<<32),"cpu-high-stale":("cpu",(1<<32)+8),
          "accounting-high-zero":("accounting",1<<32),
          "accounting-high-exhausted":("accounting",(1<<33)-75)}
def pack(values):
    assert all(type(value)is int and 0<=value<=MAX for value in values)
    return struct.pack("<"+"Q"*len(values),*values)
def words(raw):
    assert len(raw)%8==0
    return list(struct.unpack("<"+"Q"*(len(raw)//8),raw))
def changed(raw,word,value):
    values=words(raw);values[word]=value;return pack(values)
def owner(*,tid=37,incarnation=(1<<63)+5,revision=7,page=12,own=None,children=None):
    own=[101,202,303,404,505,606,707,808,909] if own is None else list(own)
    children=[MAX-13,(1<<63)+17,(1<<32)+19,23,29,31,37,41,43] if children is None else list(children)
    own_raw=pack([1,page,*own]);child_raw=pack([1,page,*children])
    assert len(own_raw)==len(child_raw)==88
    return pack([accounting.MAGIC,1,tid,incarnation,revision,page,0,0])+own_raw+child_raw+own_raw
def workspace(raw=None,seed=29):
    raw=owner() if raw is None else raw
    assert len(raw)==328
    return raw+bytes((seed+37*index)&255 for index in range(600))
def request(state,work,*,accounting_revision=None):
    w=words(state);revision=words(work[:64])[4] if accounting_revision is None else accounting_revision
    return pack([1,w[2],w[3],w[4],w[12],revision])
def publication_request(work,*,own=None,children=None):
    header=words(work[:64])
    own=work[64:152] if own is None else own
    children=work[152:240] if children is None else children
    assert len(own)==len(children)==88
    return pack([1,header[2],header[3],header[4]])+own+children
def predict(name,roots,declared=None,*,control_role=None,forced_success_status=0):
    roots=tuple(roots)
    assert name in NAMES and len(roots)==len(SIZES[name])
    declared=SIZES[name] if declared is None else tuple(declared)
    if declared!=SIZES[name]:
        return ((MAX-21) if name.startswith("accounting_") else 1),roots
    assert tuple(map(len,roots))==BACKING[name]
    if name.startswith("cpu_"):
        assert control_role is None and forced_success_status==0
        return cpu.predict(name[4:],roots,declared)
    if name.startswith("accounting_"):
        assert control_role is None and forced_success_status==0
        function=accounting.initialize if name=="accounting_init" else accounting.publish
        code,after=function(roots[0],roots[1][:328],declared)
        return code,(roots[0],after+roots[1][328:])
    q,state,work=roots
    # Existing independently authored integer models, never the HIA author/build.
    code,(_,_,snapshot)=cpu.predict("snapshot",(q[:40],state,work[328:392]))
    if code==0 and control_role=="cpu":
        assert 0<forced_success_status<=MAX
        code=forced_success_status
    after=work[:328]+snapshot+work[392:]
    if code:return code,(q,state,after)
    fields=words(q);current=work[:328]
    own=current[64:152];children=current[152:240]
    own=own[:16]+snapshot[:16]+own[32:]
    pub=pack([fields[0],fields[1],fields[2],fields[5]])+own+children
    code,staged=accounting.publish(pub,current)
    if code==0 and control_role=="accounting":
        assert 0<forced_success_status<=MAX
        code=forced_success_status
    public=current if code else staged
    return code,(q,state,public+snapshot+pub+staged)

def cases():
    result=[]
    def add(label,state=None,work=None,q=None,declared=None,status=None):
        state=cpu.owner() if state is None else state
        work=workspace() if work is None else work
        q=request(state,work) if q is None else q
        roots=(q,state,work);declared=SIZES["publish"] if declared is None else tuple(declared)
        code,_=predict("publish",roots,declared)
        if status is not None:assert code==status,(label,code,status)
        result.append(dict(label=label,entry="publish",roots=roots,declared=declared,status=code))
    base=cpu.owner();work=workspace();q=request(base,work)
    add("ordinary-complete-field-preservation",status=0)
    for phase in range(6):
        for tid in (1,37,2147483647):
            state=cpu.owner(phase=phase,tid=tid)
            add(f"valid-phase{phase}-tid{tid}",state,workspace(owner(tid=tid)),status=0)
    totals=[(0,0,0,0),(MAX,0,0,0),(0,MAX,0,0),((1<<63)-1,1<<63,0,0),
            (1<<63,(1<<63)-1,0,0),(1,1,MAX-2,0),(0,0,0,MAX),
            ((1<<32)+9,(1<<32)+11,23,29)]
    for index,buckets in enumerate(totals):
        state=cpu.owner(epoch=0,last=sum(buckets),buckets=buckets,phase=5)
        add(f"raw-fullwidth-cpu-{index}",state,status=0)
    state=cpu.owner(epoch=MAX-5,last=MAX,buckets=(1,2,1,1))
    add("high-epoch-last-maximum",state,status=0)
    for page in (10,12,63):
        for cpu_revision,accounting_revision in ((1,7),((1<<32)+9,3),(MAX,MAX-1),(MAX,MAX)):
            state=cpu.owner(revision=cpu_revision)
            current=workspace(owner(page=page,revision=accounting_revision))
            add(f"independent-revisions-page{page}-{cpu_revision}-{accounting_revision}",state,current,
                status=(MAX-74) if accounting_revision==MAX else 0)
    for incarnation,clock in ((1,1),((1<<32)+5,(1<<32)+9),(MAX,MAX)):
        state=cpu.owner(incarnation=incarnation,clock=clock)
        add(f"fullwidth-incarnation-clock-{incarnation}-{clock}",state,
            workspace(owner(incarnation=incarnation)),status=0)
    for slot,wanted in enumerate(SIZES["publish"]):
        for wrong in (0,1,wanted-1,wanted+1,(1<<32)+wanted,MAX):
            declared=list(SIZES["publish"]);declared[slot]=wrong
            add(f"shape-{slot}-{wrong}",declared=declared,status=1)
    bad_fields={0:(0,cpu.MAGIC^(1<<32)),1:(0,(1<<32)+1),2:(0,2147483648,(1<<32)+37),
                3:(0,),4:(0,),5:(6,1<<32),6:(99,159,161),7:(12,MAX),8:(18,MAX),
                9:(14,MAX),10:(20,MAX),11:(99,101,161),12:(0,),13:(1,1<<32),
                14:(1,1<<63),15:(1,MAX)}
    for word,values in bad_fields.items():
        for value in values:
            state=changed(base,word,value)
            assert not cpu.valid(words(state))
            add(f"invalid-cpu-word{word}-{value}",state,q=q,status=4)
    wrapped=cpu.owner(epoch=0,last=0,buckets=(MAX,1,0,0))
    add("invalid-cpu-modular-conservation",wrapped,q=q,status=4)
    add("zero-cpu-owner",bytes(128),q=q,status=4)
    requests={0:(0,2,(1<<32)+1),1:(0,38,(1<<32)+37),2:(0,(1<<63)+6,5),
              3:(0,8,10,(1<<32)+9,MAX),4:(0,(1<<63)+10,9)}
    for word,values in requests.items():
        for value in values:
            add(f"invalid-request-word{word}-{value}",q=changed(q,word,value),
                status={0:5,1:6,2:6,3:8,4:7}[word])
    header_bad={0:(0,accounting.MAGIC^(1<<32)),1:(0,(1<<32)+1),
                2:(0,2147483648),3:(0,),4:(0,),5:(9,64),6:(1,1<<32),7:(1,MAX)}
    for word,values in header_bad.items():
        for value in values:
            altered=changed(work,word,value)
            add(f"noncanonical-accounting-header{word}-{value}",work=altered,q=q,status=MAX-4)
    for offset in (64,152,240):
        for word,value in ((0,(1<<32)+1),(1,13)):
            add(f"noncanonical-raw-header{offset}-{word}",work=changed(work,offset//8+word,value),q=q,status=MAX-4)
    for raw_word in range(2,11):
        altered=changed(work,240//8+raw_word,words(work)[240//8+raw_word]^(1<<32))
        add(f"thread-full-record-mismatch-word{raw_word}",work=altered,q=q,status=MAX-4)
    add("zero-accounting-owner",work=workspace(bytes(328)),q=q,status=MAX-4)
    for word,value in ((2,38),(3,5)):
        add(f"canonical-accounting-wrong-identity-{word}",work=changed(work,word,value),q=q,status=MAX-10)
    for revision in (0,6,8,(1<<32)+7,MAX):
        add(f"stale-accounting-revision-{revision}",q=changed(q,5,revision),status=MAX-10)
    exhausted=workspace(owner(revision=MAX))
    add("accounting-revision-exhausted",work=exhausted,status=MAX-74)
    add("stale-before-accounting-exhaustion",work=exhausted,q=q,status=MAX-10)
    add("cpu-invalid-before-accounting-invalid",bytes(128),workspace(bytes(328)),q=q,status=4)
    add("request-version-before-accounting-invalid",work=workspace(bytes(328)),q=changed(q,0,0),status=5)
    add("shape-before-all-invalid",bytes(128),workspace(bytes(328)),q=bytes(48),declared=(47,128,928),status=1)
    # No invented monotonic clamp: publication receives supplied complete totals.
    add("old-accounting-larger-than-supplied-cpu",status=0)
    rng=random.Random(0x4350555055425631)
    for index in range(48):
        total=rng.randrange(MAX+1);cuts=sorted([0,total,*[rng.randrange(total+1) for _ in range(3)]])
        buckets=tuple(b-a for a,b in zip(cuts,cuts[1:]))
        epoch=rng.randrange(MAX-total+1);tid=rng.randrange(1,2147483648)
        incarnation=rng.randrange(1,MAX+1);clock=rng.randrange(1,MAX+1)
        state=cpu.owner(epoch=epoch,last=epoch+total,buckets=buckets,tid=tid,incarnation=incarnation,
                        clock=clock,revision=rng.randrange(1,MAX+1),phase=rng.randrange(6))
        public=owner(tid=tid,incarnation=incarnation,revision=rng.randrange(1,MAX),
                     page=(10,12,63)[index%3],own=[rng.randrange(MAX+1) for _ in range(9)],
                     children=[rng.randrange(MAX+1) for _ in range(9)])
        add(f"independent-fullwidth-preservation-{index}",state,workspace(public,seed=index),status=0)
    assert len({row["label"] for row in result})==len(result)
    assert {row["status"] for row in result}=={0,1,4,5,6,7,8,MAX-4,MAX-10,MAX-74}
    return result

def histories():
    plans=[]
    initial={"cpu_config":cpu.config(),"cpu_update":bytes(64),"accounting_config":pack([1,37,(1<<63)+5,12]),
             "accounting_request":bytes(208),"request":bytes(48),"cpu":bytes(128),"workspace":workspace(bytes(328))}
    retained=dict(initial);steps=[]
    mutable={"cpu","workspace"}
    def add(label,name,used,updates=None,want=0):
        updates={} if updates is None else updates
        assert not mutable.intersection(updates)
        retained.update(updates)
        before=tuple(retained[key] for key in used)
        code,after=predict(name,before)
        assert code==want,(label,code,want)
        for key,raw in zip(used,after,strict=True):retained[key]=raw
        steps.append((label,name,tuple(used),updates))
    def publish(label,want=0,alter=None):
        value=request(retained["cpu"],retained["workspace"])
        if alter:value=changed(value,*alter)
        add(label,"publish",("request","cpu","workspace"),{"request":value},want)
    def update(label,now,target,want=0):
        add(label,"cpu_update",("cpu_update","cpu"),
            {"cpu_update":cpu.request(retained["cpu"],now,target)},want)
    add("initialize-real-cpu-owner","cpu_init",("cpu_config","cpu"))
    add("initialize-real-accounting-prefix","accounting_init",("accounting_config","workspace"))
    new_own=pack([1,12,0,0,101,202,303,404,505,606,707])
    children=pack([1,12,MAX,(1<<63)+1,11,13,17,19,23,29,31])
    add("seed-supplied-non-cpu-and-children","accounting_publish",("accounting_request","workspace"),
        {"accounting_request":publication_request(retained["workspace"],own=new_own,children=children)})
    publish("first-publication")
    publish("same-cpu-revision-republished")
    for label,now,target in (("kernel-to-user",1010,1),("user-to-irq",1047,3),("irq-to-user",1060,1),
                             ("user-to-kernel",1117,0),("kernel-to-offcpu",1125,4),
                             ("offcpu-to-kernel",9000,0),("same-phase-zero-delta",9000,0)):
        update(label,now,target);publish("publish-"+label)
    publish("wrong-clock-keeps-whole-workspace",want=7,alter=(4,9))
    update("clock-backwards-keeps-cpu",8999,0,want=10)
    refreshed_children=pack([1,12,123,456,789,MAX,3,5,7,11,13])
    add("supplied-resource-refresh-retains-current-own","accounting_publish",("accounting_request","workspace"),
        {"accounting_request":publication_request(retained["workspace"],children=refreshed_children)})
    publish("preserve-refreshed-children")
    update("validated-numeric-exit",9019,5);publish("publish-exited-snapshot")
    update("exited-update-refused",MAX,5,want=9)
    publish("exited-snapshot-republished")
    publish("stale-accounting-keeps-public-owner",want=MAX-10,alter=(5,words(retained["workspace"][:64])[4]-1))
    publish("current-accounting-after-refusal")
    publish("stale-cpu-revision",want=8,alter=(3,words(retained["cpu"])[4]-1))
    add("cpu-reinitialize-refused","cpu_init",("cpu_config","cpu"),want=3)
    add("accounting-reinitialize-refused","accounting_init",("accounting_config","workspace"),want=MAX-113)
    plans.append(dict(name="retained-native-initialization-and-phase-history",initial=initial,steps=steps,
                      final_roots={key:retained[key] for key in ("cpu","workspace")}))
    state=cpu.owner(epoch=MAX-5,last=MAX-3,buckets=(0,2,0,0),revision=MAX-2)
    initial={"cpu_update":bytes(64),"request":bytes(48),"cpu":state,
             "workspace":workspace(owner(revision=MAX-2,own=[0,0,3,5,7,11,13,17,19]),seed=71)}
    retained=dict(initial);steps=[]
    publish("upper-range-first-publication")
    update("upper-range-enter-user",MAX-1,1);publish("publish-accounting-to-max")
    update("upper-range-user-to-kernel",MAX,0)
    publish("exhausted-accounting-preserves-prior-publication",want=MAX-74)
    publish("stale-before-exhausted-accounting",want=MAX-10,alter=(5,MAX-1))
    update("cpu-revision-exhausted",MAX,5,want=11)
    update("backwards-before-revision-exhaustion",0,0,want=10)
    plans.append(dict(name="retained-supplied-upper-bound-and-independent-exhaustion",initial=initial,steps=steps,
                      final_roots={key:retained[key] for key in ("cpu","workspace")}))
    return plans

def controls():
    state=cpu.owner();work=workspace();q=request(state,work)
    result=[]
    for name,(role,status) in CONTROLS.items():
        code,after=predict("publish",(q,state,work),control_role=role,forced_success_status=status)
        assert code==status and after[2][:328]==work[:328] and after[2][328:]!=work[328:]
        result.append(dict(name=name,control_role=role,forced_success_status=status,
                           roots=(q,state,work),declared=SIZES["publish"]))
    return result

if __name__=="__main__":
    import json
    ordinary=cases();retained=histories()
    print(json.dumps(dict(status="REFERENCE_PASS",ordinary_bridge_cases=len(ordinary),
        retained_native_calls=sum(len(plan["steps"]) for plan in retained),
        retained_bridge_calls=sum(step[1]=="publish" for plan in retained for step in plan["steps"]),
        histories=len(retained),controlled_provider_cases=len(controls()),native_calls=0),sort_keys=True))
