#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Fresh sequential owner registration/lease scenarios; no concurrent actors."""
from __future__ import annotations
import json
from pathlib import Path
U64=(1<<64)-1
REGION_BYTES=33056
OFFSETS={"r":32,"e":144,"c":176,"t0":16608,"t1":33008}
STACK0_OFFSET=224
STACK1_OFFSET=16624
BASE_CODES={"constant":0,"r":1,"e":2,"c":3,"t0":4,"t1":5}
MODE_CODES={"quiet":0,"if-enabled":1,"apic-disabled":2}
FIELD_CODES={"r":1,"e":2,"c":3}
CONTEXT_WORDS=32
CORE_WORDS=14
RECORD_WORDS=4+6+CORE_WORDS*2+1+CONTEXT_WORDS*2+1
TEXT_CAPACITY=262144


def arg(value,delta=0):
    if isinstance(value,str) and value in OFFSETS:return dict(base=value,delta=delta,value="0")
    return dict(base="constant",delta=0,value=str(value))


def call(fn,*args,mode="quiet",label=None):
    return dict(kind="call",export=fn,arguments=[v if isinstance(v,dict) else arg(v) for v in args],
                mode=mode,label=label or "native-f%d"%fn)


def write(field,index,value,label="fixture-corruption"):
    return dict(kind="write",field=field,index=index,
        value=value if isinstance(value,dict) else arg(value),label=label)


def initialize(**overrides):
    args=[arg(x) for x in ("r","e","c","t0","t1")]
    for name,value in overrides.items():args[("r","e","c","t0","t1").index(name)]=value if isinstance(value,dict) else arg(value)
    return call(19,*args,label="initialize")


def step(expected,op,mode="quiet",label=None):
    return call(21,arg("r"),expected,op,mode=mode,label=label)


def cases():
    result=[]
    def add(name,steps,category):
        result.append(dict(ordinal=len(result),id=name,category=category,actions=steps,
            fresh_region=True,owned_task_stacks_never_entered=True,physical_reclamation_claimed=False))
    add("sequential-lifetime",[
        initialize(),step(2,0),step(2,0,label="duplicate-acquire"),step(2,1,label="wrong-parity-release"),
        step(3,1),step(3,1,label="stale-release"),step(2,0,label="stale-acquire"),
        step(4,0),step(5,1),step(6,0),step(7,1),initialize()],
        "initialize-acquire-release-reacquire")
    for i in range(10):
        add("initialize-nonempty-registration-%d"%i,[write("r",i,1),initialize()],"initialization-refusal")
    for value in (1,2,3,4,1<<32,U64-1,U64):
        add("initialize-nonfresh-epoch-%d"%value,[write("e",0,value),initialize()],"initialization-refusal")
    for index,value in ((0,1),(1,0),(1,arg("t1",-144)),(2,1)):
        add("initialize-triad-%d-%d"%(index,len(result)),[write("c",index,value),initialize()],"initialization-refusal")
    bad_geometry=[
        ("r-null","r",0),("r-unaligned","r",1),("r-overrun","r",(1<<30)-72),
        ("r-u64-max","r",U64),("e-null","e",0),("e-unaligned","e",arg("e",1)),
        ("e-alias-registration","e",arg("r",8)),("e-alias-triad","e",arg("c")),
        ("c-null","c",0),("c-unaligned","c",arg("c",1)),
        ("r-alias-stack","r",arg("t0",-80)),("c-alias-stack","c",arg("t1",-24)),
        ("top0-low","t0",16384),("top1-high","t1",1<<30),
        ("top0-unaligned","t0",arg("t0",8)),("overlapping-stacks","t1",arg("t0"))]
    for name,field,value in bad_geometry:
        add("geometry-"+name,[initialize(**{field:value})],"numeric-or-overlap-refusal")
    for mode in ("if-enabled","apic-disabled"):
        x=initialize();x["mode"]=mode
        add("initialize-"+mode,[x],"live-context-refusal")
        add("acquire-"+mode,[initialize(),step(2,0,mode),step(2,0),step(3,1)],"acquire-live-refusal")
        add("release-"+mode,[initialize(),step(2,0),step(3,1,mode),step(3,1)],"release-live-refusal")
    for expected,op in ((0,0),(1,1),(2,1),(3,0),(3,1),(4,0),(2,2),(2,1<<32),
                        ((1<<32)+2,0),(1<<63,0),(U64-1,0),(U64-1,1),(U64,1)):
        add("step-refuse-%d-%d"%(expected,op),[initialize(),step(expected,op)],"exact-token-refusal")
    wrong_registration={0:0,1:0,2:0,3:arg("c",8),4:arg("c",8),5:0,6:1,7:0,8:0,9:0}
    for index,value in wrong_registration.items():
        add("step-registration-%d"%index,[initialize(),write("r",index,value),step(2,0)],
            "immutable-registration-corruption")
    add("held-registration-corruption",[initialize(),step(2,0),write("r",0,0),step(3,1)],
        "quarantine-held-no-release")
    for value in ((1<<32)+2,1<<63,U64-3):
        actions=[initialize(),write("e",0,value,label="explicit-boundary-token-seed"),
            step(2,0,label="low-word-stale-token"),step(value,0),
            step(value,0,label="replayed-free-token"),step(value+1,1)]
        if value==U64-3:actions.extend([step(U64-1,0),step(U64-1,1),step(U64,1)])
        add("full-width-boundary-%d"%value,actions,"fixture-seeded-token-boundary")
    return result


def resolve(argument,base):
    if argument["base"]=="constant":return int(argument["value"])
    return (base+OFFSETS[argument["base"]]+argument["delta"])&U64


def plans():
    values=[]
    for case in cases():
        for index,action in enumerate(case["actions"]):
            values.append(dict(ordinal=len(values),case=case["ordinal"],action_index=index,**action))
    return values


def header():
    all_cases,all_plans=cases(),plans()
    lines=["/* Generated solely from the retained lifecycle input plan; contains no expected results. */",
        "#define CASE_COUNT %du"%len(all_cases),"#define PLAN_COUNT %du"%len(all_plans),
        "#define RECORD_WORDS %du"%RECORD_WORDS,"#define TEXT_CAPACITY %du"%TEXT_CAPACITY,
        "struct Argument { u64 base,delta,value; };",
        "struct Plan { u64 region,action,kind,entry,mode,field,index,argc; struct Argument args[6]; };",
        "static const struct Plan plans[PLAN_COUNT] = {"]
    def c_arg(a):
        return "{%du,0x%016xULL,0x%016xULL}"%(BASE_CODES[a["base"]],a["delta"]&U64,int(a["value"]))
    for row in all_plans:
        is_call=row["kind"]=="call"
        args=row["arguments"] if is_call else [row["value"]]
        fields=[row["case"],row["action_index"],1 if is_call else 2,row["export"] if is_call else 0,
            MODE_CODES[row["mode"]] if is_call else 0,0 if is_call else FIELD_CODES[row["field"]],
            0 if is_call else row["index"],len(args)]
        padded=args+[arg(0)]*(6-len(args))
        lines.append("  {"+",".join(str(v)+"u" for v in fields)+",{"+",".join(c_arg(a) for a in padded)+"}},")
    lines.extend(["};",""])
    return "\n".join(lines)


if __name__=="__main__":
    print(json.dumps(dict(cases=len(cases()),plans=len(plans()),
        actual_native_calls=sum(r["kind"]=="call" for r in plans())),sort_keys=True))

