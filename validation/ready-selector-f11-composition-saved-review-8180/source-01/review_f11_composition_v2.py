#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Independent bounded saved-data review of the fixed f11 composition.
No input source, author, decoder, proof, flags engine or target is executed.
Only whole-byte identities, raw branch arithmetic and structural joins.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import resource
import stat
import sys
import time
import traceback
from decimal import Decimal

BASE = Path("/tmp/heptakernel-8180-f11-composition-peer-r-01")
OUT = BASE / "data-01"
MAX_FILE = 4 * 1024 * 1024
MAX_TOTAL = 16 * 1024 * 1024
MAX_RESULT = 2 * 1024 * 1024
AUTHOR = {"bytes":123839,"sha256":"21029db13d8f8912fb8245a545f7cdf0d394b0a71b59e6c4aff128d3b93d4b61","git_blob":"f07b6e7f282da47076a82dc227683e06983bc939"}
AUTHOR_RECIPE = {"bytes":17238,"sha256":"dac0ec701081d2fd43422b348ca93eca5d3018a0cd8b874699fc4c1927bc6dd8","git_blob":"c67d2538c617b592b266a726232861d7cf8cdf42"}
FUNCTION = {"bytes":2657,"sha256":"e8cb5fddaf3fdf816d36e7bcbd86e8aba6b782443b133f4fb1d54e193309a808","git_blob":"8bba145527f2972924150e4f396132d20e67c4b9"}
FRAGMENT = {"bytes":1919,"sha256":"23bd392902baed5b883f7a2aa84a5eceaaedfaf07efda19ec08ea581d430c8ae","git_blob":"718253bff54b6e6c2c86ab7cad76ffe5ea3b00d0"}
STATUS = "INDEPENDENT_SAVED_F11_COMPOSITION_RELATIONS_AGREE"
CHECKS = {}

class Refusal(Exception):
    pass

def require(ok,label):
    if not ok:
        raise Refusal(label)
    group=label.split(":",1)[0]
    CHECKS[group]=CHECKS.get(group,0)+1

def ident(raw):
    return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),
            "git_blob":hashlib.sha1(b"blob "+str(len(raw)).encode("ascii")+b"\0"+raw).hexdigest()}

def tri(value):
    require(isinstance(value,dict),"identity: object")
    x={k:value[k] for k in ("bytes","sha256","git_blob")}
    require(type(x["bytes"]) is int and 0<=x["bytes"]<=MAX_TOTAL,"identity: exact size")
    require(type(x["sha256"]) is str and re.fullmatch("[0-9a-f]{64}",x["sha256"]) is not None,
            "identity: SHA256")
    require(type(x["git_blob"]) is str and re.fullmatch("[0-9a-f]{40}",x["git_blob"]) is not None,
            "identity: Git")
    return x

def parse(raw):
    require(type(raw) is bytes and len(raw)<=MAX_FILE,"JSON: bounded whole bytes")
    def pairs(items):
        out={}
        for k,v in items:
            require(k not in out,"JSON: unique keys")
            out[k]=v
        return out
    def integer(token):
        require(len(token)<=256,"JSON: bounded exact integer")
        return int(token)
    def fraction(token):
        require(len(token)<=128,"JSON: bounded transport decimal")
        n=Decimal(token)
        require(n.is_finite(),"JSON: finite transport decimal")
        return n
    def invalid(token):
        raise Refusal("JSON: nonfinite "+token)
    return json.loads(raw.decode("utf-8"),object_pairs_hook=pairs,parse_int=integer,
                      parse_float=fraction,parse_constant=invalid)

def printable(value):
    if isinstance(value,Decimal):
        return {"uninterpreted_transport_decimal":str(value)}
    if isinstance(value,list):
        return [printable(v) for v in value]
    if isinstance(value,dict):
        return {k:printable(v) for k,v in value.items()}
    return value

def encoded(value):
    return (json.dumps(printable(value),sort_keys=True,ensure_ascii=True,indent=2)+"\n").encode("ascii")

def data_ident(value):
    return ident(encoded(value))

def one(items,predicate,label):
    found=[v for v in items if predicate(v)]
    require(len(found)==1,label)
    return found[0]

def pointer(region,offset=0):
    return {"k":"ptr","region":region,"offset":offset}

def variable(name):
    return {"k":"var","name":name,"b":64}

def constant(value,n):
    return value=={"k":"const","v":str(n),"b":n.bit_length()}

def edge_set(rows,normalize_ret=False):
    result=set()
    for r in rows:
        a,b=r["from"],r["to"]
        if normalize_ret and b=="return_to_caller":
            require(a in (19921,19961,20001),"edges: original RET site")
            b="return"
        require(type(a) is int and (type(b) is int or b in ("return","#UD","pre_LOCK_boundary")),
                "edges: exact endpoint types")
        require((a,b) not in result,"edges: unique pair")
        result.add((a,b))
    return result

def sorted_edges(edges):
    return [{"from":a,"to":b} for a,b in sorted(edges,key=lambda x:(x[0],str(x[1])))]

def stat_snapshot(s):
    return {"dev":str(s.st_dev),"ino":str(s.st_ino),"size":str(s.st_size),
            "mode":str(s.st_mode),"mtime_ns":str(s.st_mtime_ns),"ctime_ns":str(s.st_ctime_ns)}

def whole_read(path,expected):
    path=Path(path)
    require(path.is_absolute() and ".." not in path.parts,"IO: absolute path")
    for parent in reversed(path.parents):
        s=parent.lstat()
        require(stat.S_ISDIR(s.st_mode) and not stat.S_ISLNK(s.st_mode),"IO: real parents")
    first=path.lstat()
    require(stat.S_ISREG(first.st_mode) and stat.S_IMODE(first.st_mode)==0o600,
            "IO: regular 0600")
    require(first.st_size==expected["bytes"]<=MAX_FILE,"IO: exact bounded length")
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        require(stat_snapshot(first)==stat_snapshot(os.fstat(fd)),"IO: open/lstat")
        chunks=[];size=0
        while True:
            b=os.read(fd,min(65536,expected["bytes"]+1-size))
            if not b:
                break
            size+=len(b)
            require(size<=expected["bytes"],"IO: no growth")
            chunks.append(b)
        raw=b"".join(chunks)
        require(stat_snapshot(first)==stat_snapshot(os.fstat(fd))==stat_snapshot(path.lstat()),"IO: stable whole read")
    finally:
        os.close(fd)
    require(ident(raw)==tri(expected),"IO: complete SHA256 and Git")
    return raw,{"path":str(path),**ident(raw),"stat":stat_snapshot(first)}

def write_fresh(path,raw):
    require(len(raw)<=MAX_RESULT,"IO: bounded new output")
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    try:
        pos=0
        while pos<len(raw):
            n=os.write(fd,raw[pos:])
            require(n>0,"IO: progress")
            pos+=n
        os.fsync(fd)
    finally:
        os.close(fd)
    again,_=whole_read(path,ident(raw))
    require(again==raw,"IO: output readback")
    return ident(raw)

def inspect_source(raw,report,proof,tail):
    text=raw.decode("ascii")
    functions=list(re.finditer(r"^fn (f[0-9]+)\([^\n]*\n.*?^end\n",text,re.M|re.S))
    require(len(functions)==32 and len({m[1] for m in functions})==32,"source: complete module declarations")
    m=one(functions,lambda x:x[1]=="f11","source: unique full f11")
    require(m.start()==22640 and ident(m[0].encode())==FUNCTION,"source: full function identity")
    lines=m[0].splitlines()
    require(lines[0]=="fn f11(slot:u64,before:u64,count:u64,depart:u64,chosen:u64) -> (u64) effects(privilege,atomic,read,write,trap) entry(start)",
            "source: exact declaration and effects")
    slots=[];blocks={};active=None
    for line in lines[1:-1]:
        label=re.fullmatch(r"block ([a-z_]+)\(([^)]*)\)",line)
        assignment=re.fullmatch(r"  (\w+):(u64|u32|bool) = ([\w.]+)\(([^)]*)\)(?: (.*))?",line)
        ignored=re.fullmatch(r"  _ = ([\w.]+)\(([^)]*)\)",line)
        if label:
            name,args=label.groups()
            require(name not in blocks,"source: unique block")
            parameters=[] if not args else [v.split(":") for v in args.split(",")]
            require(all(len(v)==2 and v[1] in ("u64","u32","bool") for v in parameters),
                    "source: typed block parameters")
            active={"parameters":parameters,"operations":[],"terminator":None}
            blocks[name]=active
            for n,t in parameters:
                slots.append({"name":n,"type":t,"low":-32-16*len(slots)})
        elif assignment:
            n,t,op,args,attrs=assignment.groups()
            require(active is not None and active["terminator"] is None,"source: assignment before terminator")
            slots.append({"name":n,"type":t,"low":-32-16*len(slots)})
            active["operations"].append({"name":n,"type":t,"op":op,"args":[] if not args else args.split(","),"attributes":attrs,"raw":line})
        elif ignored:
            require(active is not None and active["terminator"] is None,"source: ignored result before terminator")
            op,args=ignored.groups()
            active["operations"].append({"name":None,"type":None,"op":op,"args":[] if not args else args.split(","),"attributes":None,"raw":line})
        else:
            require(active is not None and active["terminator"] is None
                    and re.fullmatch(r"  (?:branch \w+ \w+\([^)]*\) \w+\([^)]*\)|ret\(\w+\))",line) is not None,
                    "source: complete source line coverage")
            active["terminator"]=line
    require(list(blocks)==["start","decode","compensate","success","invalid","stale"]
            and len(slots)==70 and len({v["name"] for v in slots})==70,"source: six blocks and seventy cells")
    require(report["complete_source"]["slot_table"]==slots
            and report["complete_source"]["SSA_slots"]==70,"source: complete published slot table")
    require(proof["layout"]["ranges"][:70]==[{"kind":"value",**x,"high":x["low"]+8} for x in slots],
            "source: all saved proof cells")
    require(tail["source"]["declarations"]==[{"name":v["name"],"type":v["type"],"offset":v["low"]} for v in slots],
            "source: all saved tail cells")
    cells={x["name"]:x["low"] for x in slots}
    wanted={"addr":-816,"afterword":-1040,"rollbackword":-1056,"seen":-1072,"match":-1088,"ok":-1104,"bad":-1120,"retry":-1136}
    require(all(cells[k]==v for k,v in wanted.items()),"source: event and return cells")
    ops=[x for b in blocks.values() for x in b["operations"]]
    require(sum(x["op"].endswith(".checked") for x in ops)==6
            and sum(x["op"]=="x86.atomic.cmpxchg64" for x in ops)==1
            and sum(x["op"]=="x86.fence.mfence" for x in ops)==1
            and all(x["op"]!="call" for x in ops),"source: six shifts one event one fence no calls")
    lock=one(ops,lambda x:x["op"]=="x86.atomic.cmpxchg64","source: sole primitive")
    require(lock["args"]==["addr","afterword","rollbackword"],"source: exact primitive operands")
    require(blocks["compensate"]["terminator"]=="  branch match success() stale()","source: q/e partition")
    for name,value in (("success",0),("invalid",65),("stale",66)):
        constants=[x for x in blocks[name]["operations"] if x["op"]=="const"]
        require(len(constants)==1 and parse(constants[0]["attributes"].encode())=={"value":value}
                and blocks[name]["terminator"]=="  ret("+constants[0]["name"]+")","source: full return constants")
    require([x["raw"] for x in blocks["success"]["operations"] if x["op"]=="x86.fence.mfence"]
            ==["  _ = x86.fence.mfence()"],"source: retained success fence")
    return blocks,cells,{"function":FUNCTION,"offset":22640,"SSA_slots":70,"blocks":list(blocks),"event_cells":wanted}

def inspect_raw(raw,decoder,proof,tail,flags,report):
    require(len(raw)==73120 and raw[:7]==b"\x7fELF\x02\x01\x01","raw: fixed ELF framing")
    text=raw[64:64+72470]
    require(ident(text[18083:20002])==FRAGMENT,"raw: full 1919 bytes")
    rows=decoder["instructions"]
    require(len(rows)==334,"raw: complete row count")
    index={};edges=set();cursor=18083
    normal={"push","mov","movabs","movzbl","lea","sub","add","and","or","xor","cmp","test",
            "sete","setne","setb","setbe","shl","shr","leave","cmpxchg","mfence"}
    for row in rows:
        a,n=row["text_offset"],row["size"]
        require(type(a) is int and type(n) is int and 1<=n<=15 and a==cursor
                and row["next_offset"]==a+n and row["function"]=="f11","raw: contiguous framing")
        bits=bytes.fromhex(row["raw_hex"])
        require(len(bits)==n and bits==text[a:a+n],"raw: entire instruction equals object")
        control=row["control"];op=row["mnemonic"]
        if bits==b"\xc3":
            require(op=="ret" and control["kind"]=="return","raw: RET type")
            targets=["return"]
        elif bits==b"\x0f\x0b":
            require(op=="ud2" and control["kind"]=="trap","raw: UD2 type")
            targets=["#UD"]
        elif bits[:1]==b"\xe9":
            require(n==5 and op=="jmp","raw: JMP encoding")
            target=a+n+int.from_bytes(bits[1:],"little",signed=True)
            require(control["target"]==target and control["fallthrough"] is None,"raw: JMP displacement")
            targets=[target]
        elif bits[:2] in (b"\x0f\x84",b"\x0f\x82") or bits[:1] in (b"\x74",b"\x72"):
            near=n==6
            require((near and bits[:2] in (b"\x0f\x84",b"\x0f\x82"))
                    or (n==2 and bits[:1] in (b"\x74",b"\x72")),"raw: conditional width")
            opcode=bits[1] if near else bits[0]
            require(op==("je" if opcode in (0x84,0x74) else "jb"),"raw: conditional kind")
            target=a+n+int.from_bytes(bits[2:] if near else bits[1:],"little",signed=True)
            require(control["target"]==target and control["fallthrough"]==a+n,"raw: signed conditional displacement")
            targets=[target,a+n]
        else:
            require(op in normal and control["kind"]=="fallthrough"
                    and control["fallthrough"]==a+n and control["target"] is None,"raw: ordinary normal edge")
            targets=[a+n]
        require(control["call_fallthrough_requires_normal_return"] is False,"raw: no CALL")
        index[a]=row
        edges.update((a,t) for t in targets)
        cursor+=n
    require(cursor==20002 and len(index)==334 and len(edges)==344,"raw: complete coverage")
    require(all(type(b) is not int or b in index for a,b in edges),"raw: all internal destinations are instruction starts")
    require(edges==edge_set(decoder["graph"]["edges"],True)==edge_set(flags["function"]["all_reconstructed_edges"],True),
            "raw: independent full CFG agrees with decoder and flags")
    require({a for a,r in index.items() if r["mnemonic"]=="ret"}=={19921,19961,20001},"raw: three RETs")
    require({a for a,r in index.items() if r["mnemonic"]=="cmpxchg"}=={19811}
            and index[19811]["raw_hex"]=="f0480fb10a","raw: one bound untransferred LOCK")
    require({a for a,r in index.items() if r["mnemonic"]=="mfence"}=={19879}
            and index[19879]["raw_hex"]=="0faef0","raw: retained MFENCE")
    selected={a for a in index if 18083<=a<19816 or 19922<=a<19962}
    tailset=set(index)-selected
    require(len(selected)==307 and len(tailset)==27,"partition: 307 and 27 rows")
    require(sum(index[a]["size"] for a in selected-{19811})==1768
            and sum(index[a]["size"] for a in tailset)==146,"partition: 1768 plus 5 plus 146 bytes")
    cut={(a,"pre_LOCK_boundary" if a==19811 else b) for a,b in edges if a in selected}
    te={e for e in edges if e[0] in tailset}
    require(len(cut)==316 and len(te)==28 and cut==edge_set(proof["complete_selected_CFG_edges"]),
            "partition: complete pre-event cut")
    require(te==edge_set(tail["complete_CFG_edges"])==edge_set(tail["conditional_relation"]["complete_CFG_edges"]),
            "partition: complete tail edges")
    require((cut-{(19811,"pre_LOCK_boundary")})|{(19811,19816)}|te==edges,
            "partition: exact conditional bridge union")
    require(tail["instructions"]==[index[a] for a in sorted(tailset)],"partition: all rich tail records")
    ledger=[{"offset":a,"bytes":r["size"],"raw_hex":r["raw_hex"],
             "phase":"normal_primitive_written_contract_only" if a==19811 else
                     "post_event_tail" if a in tailset else "pre_event_relation"} for a,r in index.items()]
    partition=report["complete_function_partition"]
    require(partition["full_instruction_partition"]==ledger
            and partition["complete_CFG_edges"]==sorted_edges(edges),"partition: author full ledgers exactly recomputed")
    require(partition["pre_transferred"]=={"instructions":306,"bytes":1768,"includes_invalid_65_return":True}
            and partition["tail"]=={"instructions":27,"bytes":146,"CFG_edges":28},"partition: author totals")
    require(proof["control"]["selected_instruction_offsets"]==sorted(selected)
            and proof["control"]["excluded_post_atomic_instruction_offsets"]==sorted(tailset),"partition: original full cut selection")
    return index,edges,{"instructions":334,"bytes":1919,"edges":344,"transferred_pre":306,
                       "written_normal_primitive_only":1,"tail":27,"raw_fragment":FRAGMENT}

def inspect_flags(proof,tail,flags,report,index):
    f=flags["function"]
    require(flags["status"]=="ALL_COMPLETE_F11_CF_ZF_READS_MUST_DEFINED"
            and flags["passed"] is True and f["failures"]==[],"flags: bound successful saved result")
    consumers={}
    for c in f["consumers"]:
        key=(c["offset"],c["flag"])
        require(key not in consumers and c["status"]=="MUST_DEFINED" and c["must_defined"] is True
                and c["backward_search_equals_forward"] is True,"flags: unique must-defined saved consumer")
        require(key[0] in index and key[1] in index[key[0]]["flags"]["read"],"flags: exact instruction read")
        require(c["origins"] and all(o["is_defined"] is True and o["flag"]==key[1] for o in c["origins"]),
                "flags: all saved origins defined")
        require(c["exact_writer_offsets"]==sorted({o["writer_offset"] for o in c["origins"]}),
                "flags: exact writer union")
        consumers[key]=c
    require(len(consumers)==25 and len({a for a,b in consumers})==23,"flags: complete site domain")
    reads=[];pre_reads=[];tail_reads=[]
    for block in proof["blocks"]:
        for pi,path in enumerate(block["machine_paths"]):
            current={}
            for event in path["trace"]:
                a=event["offset"]
                for q in event["flags_read"]:
                    require(q["flag"] in current and current[q["flag"]]==(q["writer"],q["value"]),
                            "flags: saved pretrace last value/writer")
                    pre_reads.append({"function":"f11","block":block["name"],"path":pi,
                                      "instruction":a,"flag":q["flag"],"writer":q["writer"],"value":q["value"]})
                if "flags_written" in event:
                    require(event["flags_source"]==a,"flags: saved pretrace definition location")
                    for flag in ("CF","ZF"):
                        if flag in event["flags_written"]:
                            current[flag]=(a,event["flags_written"][flag])
                if "flags_forget" in event:
                    require(event["op"] in ("shl","shr")
                            and event["flags_forget"]["CF"] is True and event["flags_forget"]["ZF"] is True,
                            "flags: conservative checked-shift clobber")
                    current={}
    require(pre_reads==proof["flags_read_relations"] and len(pre_reads)==59,
            "flags: complete original 59 prepath uses")
    for route in tail["conditional_relation"]["routes"]:
        current={}
        for event in route["trace"]:
            a=event["offset"]
            require(event["raw_hex"]==index[a]["raw_hex"],"flags: tail raw trace")
            for q in event["flags_read"]:
                require(q["flag"] in current and current[q["flag"]]==(q["writer"],q["value"]),
                        "flags: fresh tail value/writer")
                tail_reads.append({"function":"f11","partition":route["partition"],
                                   "instruction":a,"flag":q["flag"],"writer":q["writer"],"value":q["value"]})
            for flag in ("CF","ZF"):
                if flag in event["flags_written"]:
                    current[flag]=(a,event["flags_written"][flag])
    require(len(tail_reads)==4 and {(q["instruction"],q["writer"]) for q in tail_reads}=={(19840,19837),(19863,19860)},
            "flags: two fresh tail sites on both equality classes")
    for phase,items in (("pre",pre_reads),("tail",tail_reads)):
        for q in items:
            key=(q["instruction"],q["flag"])
            require(key in consumers and consumers[key]["exact_writer_offsets"]==[q["writer"]],
                    "flags: exact independent reaching writer")
            annotation=index[q["writer"]]["flags"]
            require(q["flag"] in annotation["defined"] or q["flag"] in annotation["constant"],
                    "flags: writer raw annotation")
            reads.append({"phase":phase,**q,"origin_tokens":[o["token"] for o in consumers[key]["origins"]],
                          "forward_backward_origins_equal":True,"all_origins_defined":True})
    require({(q["instruction"],q["flag"]) for q in reads}==set(consumers),
            "flags: no omitted complete-function consumers")
    actual=report["complete_CF_ZF_saved_join"]
    require(actual["complete_writer_and_saved_value_joins"]==reads and actual["path_read_count"]==63
            and actual["unique_site_flag_pairs"]==25,"flags: complete composition joins recomputed")
    cas=one(f["CAS_boundaries"],lambda x:x["offset"]==19811,"flags: one CAS clobber")
    require(cas["normal_fallthrough"]==19816 and cas["all_six_arithmetic_flags_assumed"]=="UNKNOWN"
            and cas["atomic_effects_or_normal_completion_proved"] is False,"flags: normal CAS is no flag-preservation claim")
    for flag in ("CF","ZF"):
        require(cas["outgoing"][flag]==["f11:19811:"+flag+":UNKNOWN_CAS_FALLTHROUGH:normal_completion"],
                "flags: unknown CAS origin")
    require(actual["normal_CAS_flags_forgotten"]==cas,"flags: full composition clobber record")
    require(tail["conditional_relation"]["CAS_flags_consumed"] is False
            and set(tail["conditional_relation"]["CAS_flags_at_entry"].values())=={"UNKNOWN"},
            "flags: no inherited event flags used")
    return {"saved_value_writer_joins":reads,"path_reads":63,"site_flag_pairs":25,
            "sites":23,"CAS_flags_all_unknown":True,
            "independent_flags_engine_not_reexecuted":True}

def inspect_writes(proof,tail,report,index):
    traces=[("pre","prologue",0,proof["entry"]["trace"])]
    for block in proof["blocks"]:
        traces.extend(("pre",block["name"],i,p["trace"]) for i,p in enumerate(block["machine_paths"]))
    traces.extend(("tail",p["source_block"],i,p["trace"]) for i,p in enumerate(tail["conditional_relation"]["routes"]))
    coverage=set();sites=set();records=[];paths=[]
    for phase,block,pi,events in traces:
        path_records=[]
        for event in events:
            a=event["offset"]
            require(a in index,"writes: saved instruction in fixed function")
            row=index[a];coverage.add(a)
            if a==19811:
                require(phase=="pre" and event["memory_writes"]==[]
                        and event["atomic_preinstruction_boundary"]["target_memory_read_or_written"] is False,
                        "writes: LOCK not transferred or included as ordinary write")
                continue
            require(row["mnemonic"]!="cmpxchg","writes: no other atomic row")
            require((event["end"]==row["next_offset"]) if phase=="pre" else
                    (event["raw_hex"]==row["raw_hex"]),"writes: complete saved instruction")
            destinations=[o for o in row["operands"] if o["kind"]=="memory" and "write" in o["access"]]
            if row["mnemonic"]=="push":
                require(a==18083 and row["raw_hex"]=="55" and not destinations,"writes: only entry PUSH")
                count=1
            else:
                require(len(destinations)<=1 and all(o["width"]==64 and o["access"]=="write" for o in destinations),
                        "writes: ordinary qword destinations")
                count=len(destinations)
                if count:
                    require(row["mnemonic"]=="mov","writes: all other stores are MOV")
            require(len(event["memory_writes"])==count,"writes: no missing or invented destination")
            for w in event["memory_writes"]:
                if phase=="pre":
                    require(w["width"]==64 and w["address"]["k"]=="ptr","writes: exact prewrite qword")
                    region=w["address"]["region"];offset=w["address"]["offset"]
                else:
                    require(w["bytes"]==8,"writes: exact tail qword")
                    region={"private_activation":"frame","external_result":"output"}.get(w["region"],w["region"])
                    offset=w["offset"] if region=="frame" else 0
                require(type(offset) is int and offset%8==0 and region in ("frame","output"),
                        "writes: no partial cell aliases or extra region")
                if region=="frame":
                    require(-1712<=offset and offset+8<=8,"writes: bounded activation excluding incoming RET")
                    if a==18083:
                        require(offset==0 and w["value"]==pointer("caller_bp"),"writes: entry saved BP")
                    else:
                        require(offset<0 and destinations and destinations[0]["base"]=="rbp"
                                and destinations[0]["index"] is None and destinations[0]["displacement"]==offset,
                                "writes: exact private frame operand")
                else:
                    require(offset==0 and a in (19913,19953,19993) and destinations
                            and destinations[0]["base"]=="rdx" and destinations[0]["index"] is None
                            and destinations[0]["displacement"]==0,"writes: exact declared result store")
                    if phase=="tail":
                        require(w["pointer"]==["symbolic_pointer","saved_output"]
                                and w["physical_nonaliasing_is_explicit_premise"] is True,
                                "writes: preserved output pointer under nonaliasing premise")
                record={"phase":phase,"block":block,"path":pi,"instruction":a,"raw_hex":row["raw_hex"],
                        "abstract_region":region,"half_open":[offset,offset+8],"value":w["value"]}
                records.append(record);path_records.append(record);sites.add(a)
        paths.append({"phase":phase,"block":block,"path":pi,"trace_identity":data_ident(events),
                      "ordinary_writes":len(path_records),
                      "output_writes":sum(x["abstract_region"]=="output" for x in path_records)})
    rawsites={a for a,r in index.items() if a!=19811 and
              (r["mnemonic"]=="push" or any(o["kind"]=="memory" and "write" in o["access"] for o in r["operands"]))}
    require(coverage==set(index) and sites==rawsites,"writes: every raw row and all ordinary store sites")
    actual=report["ordinary_write_footprint"]
    require(actual["all_saved_path_write_records"]==records and actual["per_path"]==paths
            and actual["ordinary_raw_write_sites"]==sorted(rawsites),"writes: entire published footprint recomputed")
    require(actual["incoming_RET_qword_is_never_written_by_ordinary_code"] is True
            and actual["no_additional_ordinary_memory_write_site_in_the_fixed_decoded_function"] is True,
            "writes: narrow ordinary store conclusion")
    require(actual["unique_shared_write"]=={"instruction":19811,"bytes":8,
            "source":"separate written normal LOCK premise only","q_equal_e":"write d","q_not_equal_e":"write q",
            "executed_or_physically_validated_here":False},"writes: separate conditional shared event")
    require(actual["physical_region_separation_and_no_extra_asynchronous_or_callee_writes_remain_premises"] is True,
            "writes: geometry does not discharge physical preservation")
    return {"complete_raw_coverage":len(coverage),"ordinary_write_sites":sorted(rawsites),
            "saved_path_write_records":len(records),"per_path":paths,
            "ordinary_frame_half_open":[-1712,8],"incoming_RET_not_written":True,
            "external_write_only_declared_output":True,"physical_isolation_still_assumed":True}

def substitute(value,binding,budget,depth=0):
    budget[0]+=1
    require(budget[0]<=40000 and depth<=128,"substitution: bounded saved tree")
    if isinstance(value,list):
        return [substitute(v,binding,budget,depth+1) for v in value]
    if isinstance(value,dict):
        if value.get("k")=="var":
            require(value["name"] in binding,"substitution: complete local binding")
            return binding[value["name"]]
        return {k:substitute(v,binding,budget,depth+1) for k,v in value.items()}
    require(value is None or type(value) in (str,int,bool),"substitution: exact leaf")
    return value

def positive_atoms(conditions):
    out=[];budget=[0]
    def visit(x,depth):
        budget[0]+=1
        require(depth<=128 and budget[0]<=10000,"conditions: bounded positive tree")
        if isinstance(x,dict) and x.get("k")=="bool_and":
            require(set(x)=={"k","a","b"} and x["b"]==1 and len(x["a"])==2,"conditions: exact conjunction")
            for y in x["a"]:
                visit(y,depth+1)
        else:
            out.append(x)
    require(isinstance(conditions,list) and len(conditions)<=32,"conditions: bounded outer conjunction")
    for x in conditions:
        visit(x,0)
    return out

def inspect_guards(proof,shifts,report,index,cells):
    require(type(shifts["source_SSA_slots"]) is int and shifts["source_SSA_slots"]==len(cells)==70,
            "guards: actual count schema")
    require(shifts["unchanged_eleven_preproof_preconditions"]==proof["preconditions"],
            "guards: unchanged full original premises")
    saved=report["six_shift_and_separate_alignment_join"]
    specs=[("decode","g","shift",18934,18938,18940,18942,[32,32]),
           ("decode","upper","n",18990,18994,18996,18998,[1,32]),
           ("decode","depbit","dep",19056,19060,19062,19064,[0,31]),
           ("decode","selbit","sel",19088,19092,19094,19096,[0,31]),
           ("compensate","afterhigh","sh",19685,19689,19691,19693,[32,32]),
           ("compensate","rollbackhigh","sh",19717,19721,19723,19725,[32,32])]
    require(len(shifts["six_local_guard_joins"])==len(saved["six_complete_local_guard_joins"])==6,
            "guards: all six joins")
    for spec,prior,current in zip(specs,shifts["six_local_guard_joins"],saved["six_complete_local_guard_joins"]):
        block,name,count,cmpat,jbat,trap,shift,bounds=spec
        require((prior["block"],prior["result"],prior["CMP"],prior["JB"],prior["UD2"],prior["shift"],prior["range"])
                ==(block,name,cmpat,jbat,trap,shift,bounds),"guards: precise fixed sites")
        require(prior["count_cell"]==cells[count] and prior["result_cell"]==cells[name],"guards: source-derived cells")
        require(prior["complete_raw_rows"]==[index[a] for a in (cmpat-7,cmpat,jbat,trap,shift,shift+3)],
                "guards: complete saved raw window")
        require(index[cmpat-7]["raw_hex"]=="488b8d"+cells[count].to_bytes(4,"little",signed=True).hex()
                and index[cmpat]["raw_hex"]=="4883f940" and index[jbat]["raw_hex"]=="7202"
                and index[trap]["raw_hex"]=="0f0b","guards: full count load and unsigned guard")
        require(current=={"block":block,"result":name,"CMP":cmpat,"JB":jbat,"UD2":trap,"shift":shift,
                          "full_count":prior["full_RCX"],"source_count_cell":prior["count_cell"],"range":bounds,
                          "saved_guard_paths":prior["saved_guard_paths"],"whole_local_join":data_ident(prior)},
                "guards: complete composition per-site binding")
    paths=proof["entry_relation"]["entry_to_terminal_paths"]
    originals=shifts["three_variable_entry_exclusions"]
    require(len(originals)==3 and len(saved["three_variable_entry_exclusions"])==3,"guards: three variable exclusions")
    for previous,current in zip(originals,saved["three_variable_entry_exclusions"]):
        p=one(paths,lambda v:v["kind"]=="trap" and v["machine_trap_offset"]==previous["UD2"],
              "guards: original conditional entry trap")
        local=one(shifts["six_local_guard_joins"],lambda v:v["UD2"]==previous["UD2"],"guards: corresponding local count")
        require(previous["complete_entry_condition"]==p["condition"]
                and previous["last_parameter_bindings"]==p["relations"][-1]["parameter_bindings"],
                "guards: full saved entry condition and phi binding")
        require(substitute(local["full_RCX"],previous["last_parameter_bindings"],[0])==previous["entry_count"],
                "guards: count structural substitution")
        atoms=positive_atoms(p["condition"])
        require(len(previous["entry_range_facts"])==4 and all(q in atoms for q in previous["entry_range_facts"]),
                "guards: positive saved range facts occur in full condition")
        bad={"k":"not","a":[{"k":"lt","a":[previous["entry_count"],{"k":"const","v":"64","b":7}],"b":1}],"b":1}
        require(bad in atoms and all(type(x) is int for x in previous["range"])
                and 0<=previous["range"][0]<=previous["range"][1]<64,
                "guards: stated range excludes unsigned full-count failure")
        require(current["whole_entry_path"]==data_ident(p)
                and current["whole_actual_exclusion"]==data_ident(previous)
                and current["positive_facts"]==previous["entry_range_facts"]
                and current["entry_count"]==previous["entry_count"],"guards: complete preserved exclusion")
    require(saved["three_constant_excluded_instances"]==shifts["three_constant_excluded_instances"]
            ==proof["entry_relation"]["constant_excluded_paths"],"guards: constant-false path history")
    alignment=shifts["separate_alignment"]
    require(saved["separate_alignment"]==alignment and alignment["UD2"]==19795,
            "guards: entire separate alignment argument")
    require(alignment["actual_raw_rows"]==[index[a] for a in (19783,19790,19793,19795)]
            and index[19790]["raw_hex"]=="f6c207" and index[19793]["raw_hex"]=="7402",
            "guards: real DL mask and short branch")
    require(alignment["physical_mapping_access_authority_alias_or_memory_type_proved"] is False,
            "guards: integer alignment is no physical authority")
    require({a for a,r in index.items() if r["mnemonic"]=="ud2"}=={x[5] for x in specs}|{19795},
            "guards: all seven raw trap sites remain")
    return {"six_sites":[{"CMP":x[3],"JB":x[4],"UD2":x[5],"shift":x[6],"range":x[7]} for x in specs],
            "alignment_UD2":19795,"raw_traps_not_deleted":True,
            "saved_symbolic_range_semantics_not_reexecuted":True}

def inspect_bridge(raw,proof,reader,tail,report):
    event=one(proof["entry_relation"]["entry_to_terminal_paths"],lambda p:p["kind"]=="atomic_boundary",
              "bridge: sole saved event route")
    require(event["offset"]==19811 and event["source_operation"]=="x86.atomic.cmpxchg64"
            and event["atomic_operations_transferred"]==0 and event["target_memory_accessed"] is False,
            "bridge: exact untransferred prestate")
    a,e,d=event["source_arguments"]
    require(a==variable("f11.entry.slot") and event["machine_argument_registers"]=={"RDX":a,"RAX":e,"RCX":d},
            "bridge: source value to actual three registers")
    require(event["algebra"]["expected"]==e and event["algebra"]["desired"]==d,
            "bridge: bound source expected and desired")
    last=event["relations"][-1]
    block=one(proof["blocks"],lambda b:b["name"]=="compensate","bridge: compensate block")
    local=block["machine_paths"][last["machine_path"]]
    budget=[0]
    require(substitute(local["args"],last["parameter_bindings"],budget)==[a,e,d],
            "bridge: complete boundary argument substitution")
    require(substitute(local["assigned"],last["parameter_bindings"],budget)==last["instantiated_assignments"],
            "bridge: complete saved local assignments")
    local_state=local["trace"][-1]["atomic_preinstruction_boundary"]["preserved_frame_and_control"]
    require(substitute(local_state,last["parameter_bindings"],budget)==event["preserved_frame_and_control"],
            "bridge: complete local control substitution")
    saved=event["preserved_frame_and_control"]
    require(saved["RBP"]==pointer("frame") and saved["RSP"]==pointer("frame",-1712),
            "bridge: fixed live frame")
    expected={"address_cell":(-816,a),"expected_cell":(-1040,e),"desired_cell":(-1056,d),
              "saved_output_pointer":(-8,pointer("output")),"saved_RBP":(0,pointer("caller_bp")),
              "incoming_return_address":(8,pointer("return_ip"))}
    for name,(offset,value) in expected.items():
        require(saved[name]=={"address":pointer("frame",offset),"value":value},
                "bridge: persistent value/control cell "+name)
    require(saved["no_external_output_write"] is True and saved["no_prospective_atomic_target_access"] is True,
            "bridge: prestate has no event effect")
    writes={}
    for item in local["trace"][:-1]:
        for w in item["memory_writes"]:
            require(w["width"]==64 and w["address"]["region"]=="frame"
                    and w["address"]["offset"]%8==0,"bridge: local prestate writes stay in frame")
            writes[w["address"]["offset"]]=(item["offset"],w["value"])
    for name,offset in (("expected_cell",-1040),("desired_cell",-1056)):
        require(offset in writes and writes[offset][1]==local_state[name]["value"],
                "bridge: final ordinary value writer remains live")
    require(report["entry_to_preinstruction"]==reader["entry_relation"],
            "bridge: whole independent pre-reader entry join")
    actual=report["normal_primitive_bridge"]
    require(actual["instruction"]==19811 and actual["raw_hex"]=="f0480fb10a" and actual["normal_next"]==19816,
            "bridge: actual encoding and normal continuation")
    require(actual["pre"]=={"RDX":a,"RAX":e,"RCX":d,"RBP":saved["RBP"],"RSP":saved["RSP"],
                           "persistent_frame_and_controls":saved},"bridge: entire published prestate")
    contract=parse(raw["tail_interface"]);generic=parse(raw["primitive"])
    normal=contract["normal_cmpxchg64"]
    require(normal==generic["normal_cmpxchg64"]==actual["normal_primitive_contract"],
            "bridge: exact written normal ISA premise")
    require(normal["cases"]==[
        {"when":"q==e","destination_write":"d","RAX":"q (equal to e)","ZF":1},
        {"when":"q!=e","destination_write":"q","RAX":"q","ZF":0}],
        "bridge: both event cases retain full read/write access")
    require(actual["normal_cases"]==normal["cases"] and actual["symbol_binding"]["a"]==a
            and actual["symbol_binding"]["e"]==e and actual["symbol_binding"]["d"]==d,
            "bridge: same full-u64 event arguments")
    require(actual["post"]["RAX"]==["variable64","q"] and actual["post"]["RBP"]=="P"
            and actual["post"]["RSP"]=="P-1712"
            and actual["post"]["arithmetic_flags"]=={f:"UNKNOWN" for f in ("CF","PF","AF","ZF","SF","OF")},
            "bridge: normal event supplies only q and preserved control")
    require(actual["f11_explicit_environment"]==contract["environment"]
            and actual["physical_conditions_are_not_discharged_by_saved_bytes"] is True
            and actual["hardware_or_target_execution"] is False,"bridge: premises not physical conclusions")
    require(report["unchanged_original_eleven_preconditions"]==proof["preconditions"]
            and len(proof["preconditions"])==11
            and report["original_strong_noninterference_not_weakened_by_permissive_primitive_history"] is True,
            "bridge: full original conjunction retained")
    require(report["tail_original_explicit_premises"]==tail["explicit_premises"]
            and report["full_f11_normal_environment"]==contract["environment"],"bridge: complete tail premises retained")
    require(contract["environment"]["f11_stack"]["complete_activation_half_open"]==[-1712,16],
            "bridge: incoming RET included in complete activation")
    parent=report["additional_enclosing_f10_obligation"]
    require(parent["conditional_f11_activation_translation"]=={"f11_relative":[-1712,16],"f10_relative":[-3536,-1808]}
            and parent["entire_live_f10_parent_half_open"]==[-1808,16]
            and parent["caller_entry_argument_values_or_callsite_machine_relation_adopted"] is False
            and parent["full_f10_refinement_or_runtime_admission"] is False,
            "bridge: outer caller obligations remain separate")
    expected_parent_clauses=[
        "S is physically disjoint from the entire live f10 parent [-1808,16), including unrelated locals, saved output pointer, saved BP and incoming RET.",
        "S is also physically disjoint from the complete child activation, code, outer argument/result regions and all other proof-owned private cells.",
        "The child's ordinary writes are confined to its activation and the one declared output qword. The enclosing caller must bind that qword to its admitted result region and allow exactly that result write.",
        "The complete parent and all unmodified argument/output/code regions remain stable except for the explicitly admitted result write; no unmodeled callee or asynchronous writes occur.",
        "Different virtual addresses or nonoverlapping numerical offsets alone establish no physical isolation."]
    require(parent["required_physical_nonaliasing"]==expected_parent_clauses,
            "bridge: complete explicit enclosing preservation clauses")
    history=report["written_primitive_history_preserved"]
    require(history=={"paper":ident(raw["primitive"]),"paper_status":generic["status"],
            "f11_interface":ident(raw["tail_interface"]),"f11_interface_status":contract["status"],
            "historical_source_only_fields_not_rewritten":True},
            "bridge: written historical premises are not relabelled as execution")
    return contract,{"event":19811,"normal_next":19816,"argument_values":{"a":a,"e":e,"d":d},
                     "persistent_control_state":saved,
                     "last_local_expected_writer":writes[-1040][0],
                     "last_local_desired_writer":writes[-1056][0],
                     "structural_substitution_nodes":budget[0],
                     "activation":[-1712,16],"physical_and_normal_ISA_premises_not_discharged":True}

def inspect_returns(proof,tail,report,index,edges,contract):
    rel=tail["conditional_relation"]
    require(rel["domain"]=="All q,e in unsigned 64-bit bit patterns; two complementary equality classes.",
            "returns: full-u64 symbolic domain")
    require(rel["partition_exhaustiveness"]=="q=e or q!=e; no numeric sample representatives are used.",
            "returns: complementary exhaustive classes")
    specs=[("q == e","success",0,[19879],19921,-1104,19892,19913),
           ("q != e","stale",66,[],20001,-1136,19972,19993)]
    result=report["normal_return_composition"]
    require(len(rel["routes"])==len(result["normal_event_tail_paths"])==2,"returns: exact two normal classes")
    seen=set();routes=[]
    for route,actual,spec in zip(rel["routes"],result["normal_event_tail_paths"],specs):
        partition,block,n,fences,ret,slot,storeat,outat=spec
        require(route["partition"]==partition and route["source_block"]==block
                and route["source_return_constant"]==n and route["normal_fences"]==fences,
                "returns: source branch and complete qword constant")
        trace=route["trace"]
        require(trace[0]["offset"]==19816 and trace[-1]["offset"]==ret
                and route["instructions_on_path"]==len(trace),"returns: complete trace endpoints")
        for i,event in enumerate(trace):
            a=event["offset"];seen.add(a)
            require(event["raw_hex"]==index[a]["raw_hex"] and event["op"]==index[a]["mnemonic"],
                    "returns: complete trace raw record")
            target=trace[i+1]["offset"] if i+1<len(trace) else "return"
            require((a,target) in edges and event["next"]==target,"returns: every trace follows fixed CFG")
        by={t["offset"]:t for t in trace}
        require(by[19816]["memory_writes"]==[
                    {"region":"private_activation","offset":-1072,"bytes":8,"value":["variable64","q"]}],
                "returns: event q is saved into source seen")
        require(by[19830]["memory_reads"]==[
                    {"region":"private_activation","offset":-1040,"bytes":8,"value":["variable64","e"],
                     "writer":"preserved_postprimitive_premise"}],"returns: preserved expected qword reload")
        equality=["eq64",["variable64","q"],["variable64","e"]]
        require(by[19840]["flags_read"]==[{"flag":"ZF","value":equality,"writer":19837}]
                and by[19863]["flags_read"]==[{"flag":"ZF","value":["not",equality],"writer":19860}],
                "returns: fresh equality and test predicates")
        require(by[19846]["memory_writes"]==[
                    {"region":"private_activation","offset":-1088,"bytes":8,
                     "value":["boolean_word",64,equality]}],"returns: normalized full-word Boolean")
        output={"region":"external_result","offset":outat,"bytes":8,"value":["constant",64,n],
                "pointer":["symbolic_pointer","saved_output"],"physical_nonaliasing_is_explicit_premise":True}
        require(route["output_write"]==output and by[outat]["memory_writes"]==[output]
                and by[storeat]["memory_writes"]==[
                    {"region":"private_activation","offset":slot,"bytes":8,"value":["constant",64,n]}],
                "returns: actual complete source/result stores")

        restored={"caller_BP":["variable64","saved_caller_BP"],"post_RET_RSP":["frame_address","P",16],
                  "ret_offset":ret,"return_pc":["variable64","saved_return_PC"]}
        require(route["returned"]==restored,"returns: both controls and normal post-RET RSP")
        for offset,value in ((-8,["symbolic_pointer","saved_output"]),(0,["variable64","saved_caller_BP"]),
                             (8,["variable64","saved_return_PC"])):
            rr=[w for t in trace for w in t["memory_reads"] if w["offset"]==offset]
            require(len(rr)==1 and rr[0]["bytes"]==8 and rr[0]["value"]==value,
                    "returns: each saved output/control qword consumed exactly once")
        require(route["no_shared_value_at_return_is_inferred"] is True
                and route["no_return_is_asserted_if_fence_or_epilogue_fails"] is True,
                "returns: no lifetime or fault-completion inference")
        require([t["offset"] for t in trace if t["op"]=="mfence"]==fences,"returns: retained fence only in success")
        if fences:
            require(by[19879]["normal_MFENCE_completion_is_a_premise"] is True
                    and by[19879]["physical_ordering_or_shared_value_at_return_proved"] is False,
                    "returns: no observed physical fence result")
        require(actual["partition"]==partition and actual["source_block"]==block
                and actual["normal_return"]==n and actual["normal_fences_required"]==fences
                and actual["normal_RET"]==ret and actual["full_saved_trace_identity"]==data_ident(trace)
                and actual["output_write"]==output and actual["restored_controls"]==restored,
                "returns: complete published route bound to original tail")
        routes.append({"partition":partition,"return":n,"required_normal_fences":fences,"RET":ret,
                       "whole_trace":data_ident(trace),"instructions":len(trace)})
    require(seen=={x["text_offset"] for x in tail["instructions"]}==set(rel["complete_instruction_coverage"]),
            "returns: all 27 tail instructions covered")
    invalid=[p for p in proof["entry_relation"]["entry_to_terminal_paths"] if p["kind"]=="ret"]
    require(len(invalid)==len(result["invalid_65_paths"])==2,"returns: both independent invalid paths")
    for old,current in zip(invalid,result["invalid_65_paths"]):
        require(constant(old["source_value"],65) and old["machine_result_qword"]==old["source_value"]
                and old["atomic_operations"]==old["fence_operations"]==0
                and old["original_RBP_RSP_and_return_address_restored"] is True,
                "returns: saved invalid full output and normal control")
        require(current=={"route":old["route"],"entry_condition":old["condition"],"normal_return":65,
                          "original_saved_path_identity":data_ident(old),"atomic_events":0,"source_fences":0},
                "returns: complete published invalid path")
    require(result["ordinary_return_set_under_all_stated_normal_and_noninterference_premises"]==[0,65,66]
            and result["no_guarantee_of_termination_or_normal_completion_without_the_premises"] is True,
            "returns: conditional return set only")
    return {"normal_tail_routes":routes,"pre_event_invalid_routes":2,
            "conditional_returns":[0,65,66],"no_shared_cell_value_at_return_inferred":True}

def inspect_custody(raw,report,manifest):
    recipe=parse(raw["composition_recipe"])
    original=parse(raw["composition_original"])
    require(ident(raw["composition_source"])==AUTHOR and ident(raw["composition_recipe"])==AUTHOR_RECIPE,
            "custody: exact reviewed current source and frozen recipe")
    require(tri(recipe["method"])==AUTHOR and len(recipe["fixed_inputs"])==41
            and recipe["input_bytes"]==7482301,"custody: complete fixed source-stage domain")
    require(original["schema"]=="heptakernel.f11-composition-v2-original-execution.v1"
            and original["status"]=="ONE_NEW_REVISION_SAVED_DATA_COMPOSITION_COMPLETED",
            "custody: exact original success schema")
    require(tri(original["source"])==AUTHOR and tri(original["recipe"])==AUTHOR_RECIPE
            and original["invocation"]==recipe["invocation"],"custody: exact current original invocation")
    terminal=original["original_terminal"]
    require(terminal["chunk_id"]=="8f9042" and type(terminal["exit_code"]) is int
            and terminal["exit_code"]==0 and terminal["output"]=="","custody: original external exit zero")
    require(original["original_initial"]==terminal
            and original["initial_and_terminal_are_same_synchronous_tool_record"] is True
            and all(k not in original for k in ("original_session_id","original_polls")),
            "custody: actual synchronous record without invented session or polls")
    require(original["maximum_new_version_invocations"]==1
            and original["observation_scope"]=={"new_revision_composition_calls":1,
                "old_author_proof_decoder_flags_reader_calls":0,"compiler_calls":0,
                "target_CPU_or_guest_calls":0,"ref_updates":0,
                "hardware_or_unconditional_kernel_qualification":False},
            "custody: single new call and no old method or target calls")
    for stream in ("stdout","stderr"):
        b=raw["composition_"+stream];rec=original["complete_"+stream]
        require(tri(rec)==ident(b) and rec["complete_text"].encode("utf-8")==b
                and rec["path"]==recipe["output"][stream] and rec["mode"]=="0o600",
                "custody: complete original "+stream)
    require(raw["composition_stderr"]==b"" and tri(original["report"])==ident(raw["composition_result"]),
            "custody: exact whole original result and empty stderr")
    prelaunch=original["prelaunch"]["original"]
    require(prelaunch["chunk_id"]=="db5f2a" and prelaunch["exit_code"]==0,"custody: original prelaunch observation")
    launchdata=parse(prelaunch["output"].encode())
    require(launchdata["absent"]==[recipe["output"]["directory"],recipe["output"]["stdout"],recipe["output"]["stderr"]]
            and launchdata["new_composition_calls"]==0,"custody: original three fresh outputs")
    capture=original["first_saved_capture"]["original"]
    require(capture["chunk_id"]=="66a78c" and capture["exit_code"]==0,"custody: original saved result capture")
    captured=parse(capture["output"].encode())
    require(captured["directory"]==["f11-composition.json"] and captured["failure_marker_absent"] is True
            and tri(captured["report"])==ident(raw["composition_result"]),"custody: original output and failure status")
    attempts=original["saved_readback_attempts"]
    require(len(attempts)==2 and attempts[0]["original"]["chunk_id"]=="024a49"
            and attempts[0]["original"]["exit_code"]==1 and attempts[1]["original"]["chunk_id"]=="999111"
            and attempts[1]["original"]["exit_code"]==0,"custody: retained metadata-reader failure and separate revision")
    rbraw=attempts[1]["original"]["output"].encode("utf-8")
    require(ident(rbraw)==tri(original["complete_forty_two_postread_record"]),
            "custody: complete original saved readback identity")
    rb=parse(rbraw)
    require(rb["schema"]=="heptakernel.f11-composition-v2-saved-readback.v1"
            and rb["status"]=="COMPLETE_ORIGINAL_RESULT_STREAMS_AND_42_POSTREADS_BOUND"
            and rb["whole_receipts_equal_before_after_and_saved_readback"] is True
            and rb["whole_bytes"]==7606140 and rb["new_checker_calls"]==0
            and rb["old_author_or_decoder_or_target_calls"]==0,"custody: actual 42-file metadata receipt")
    require(rb["failure_marker_absent"] is True and rb["output_directory"]==["f11-composition.json"]
            and tri(rb["report"])==ident(raw["composition_result"]),"custody: final original exclusive result")
    summary=parse(raw["composition_stdout"])
    require(summary["status"]==report["status"]=="SAVED_CONDITIONAL_F11_COMPOSITION_JOIN_PASS"
            and tri(summary["report"])==ident(raw["composition_result"])
            and rb["complete_summary"]==summary,"custody: full stdout binds result")
    counts={"instructions":334,"bytes":1919,"CFG_edges":344,"pre_transferred":306,"written_primitive_only":1,
            "tail_instructions":27,"invalid_routes":2,"normal_event_routes":1,"tail_equality_partitions":2,
            "CF_ZF_path_reads":63,"CF_ZF_site_flag_pairs":25,"new_refusal_controls":5,"whole_postreads":42,
            "old_author_or_decoder_calls":0,"target_execution":0}
    for k,v in counts.items():
        require(type(summary[k]) is int and summary[k]==v,"custody: exact observed count "+k)
    require(summary["complete_postreads_equal"] is True and report["complete_postreads_equal"] is True,
            "custody: whole report postread status")
    receipts=report["whole_input_and_method_receipts"]
    require(set(receipts)==set(recipe["fixed_inputs"])|{"new_method"},"custody: all 42 original roles")
    require(set(rb["all_forty_two_whole_files"])==set(receipts),"custody: exact original saved-readback role set")
    for role,r in receipts.items():
        pin=AUTHOR if role=="new_method" else recipe["fixed_inputs"][role]
        data=raw["composition_source"] if role=="new_method" else raw[role]
        require(r["equal"] is True and r["before"]==r["after"] and tri(r["before"])==tri(pin)==ident(data),
                "custody: exact complete receipt and current data "+role)
        require(rb["all_forty_two_whole_files"][role]==r["after"],"custody: original stat receipts and saved readback agree")
        expected_path=recipe["method"]["path"] if role=="new_method" else pin["path"]
        require(r["before"]["path"]==expected_path,"custody: actual original receipt path")
        s=r["before"]["stat"]
        require(set(s)=={"dev","ino","size","mode","mtime_ns","ctime_ns"}
                and all(type(v) is str and re.fullmatch(r"-?\d+",v) for v in s.values()),
                "custody: lossless original stat integer strings")
        require(int(s["size"])==pin["bytes"] and stat.S_IMODE(int(s["mode"]))==0o600,
                "custody: original stat size/mode")
    require(report["all_fixed_inputs"]=={k:tri(v) for k,v in recipe["fixed_inputs"].items()}
            and tri(report["new_method"])==AUTHOR,"custody: complete report input and self table")
    capture_table=original["full_report_capture"]
    require(capture_table["all_chunks_whole_file_pinned_before_slicing"] is True
            and capture_table["chunk_characters"]==40000
            and tri(capture_table["complete_reassembled_identity"])==ident(raw["composition_result"]),
            "custody: full original report transport identity")
    chunks=[];cursor=0
    require(len(capture_table["records"])==13,"custody: complete thirteen captured pieces")
    for item in capture_table["records"]:
        record=item["original"]
        require(record["exit_code"]==0,"custody: original capture piece completed")
        piece=parse(record["output"].encode())
        require(type(piece["start"]) is int and piece["start"]==item["start"]==cursor
                and type(piece["end"]) is int and piece["end"]==cursor+len(piece["text"])
                and 0<len(piece["text"])<=40000,"custody: exact contiguous piece range")
        chunks.append(piece["text"]);cursor=piece["end"]
    require("".join(chunks).encode("ascii")==raw["composition_result"],
            "custody: complete captured bytes rejoin exact saved result")

    failed=parse(raw["failed_report"]);fx=parse(raw["failed_original"])
    require(fx["original_terminal"]["chunk_id"]=="c3effe" and fx["original_terminal"]["exit_code"]==1,
            "custody: retained first failed external invocation")
    require(failed["status"]=="FAIL" and failed["first_error"]["message"]=="same full source function and seventy slots"
            and failed["all_expected_postreads_completed_equal"] is True
            and failed["expected_whole_postreads"]==42,"custody: exact old count-schema failure")
    require(tri(fx["failure"])==ident(raw["failed_report"])==tri(fx["stderr"])
            and fx["stderr"]["complete_text"].encode()==raw["failed_report"]
            and fx["stdout"]["complete_text"]=="" and fx["success_report_absent"] is True,
            "custody: complete retained original failure streams")
    require(fx["calls"]["same_source_reruns"]==0
            and fx["no_success_or_full_f11_composition_qualification_claimed"] is True,
            "custody: no relabelled old success or repeat")
    require(len(failed["after"])==42 and all(v["equal"] is True and v["before"]==v["after"] for v in failed["after"].values()),
            "custody: old failure exact afterread preservation")
    origins=report["bound_original_results"]
    original_inputs={
        "saved_pre_reader":parse(raw["reader_original"])["original_terminal"],
        "six_shift_and_alignment":parse(raw["shifts_original"])["original_terminal"],
        "tail_author":parse(raw["tail_original"])["original_terminal"],
        "tail_independent_reader":parse(raw["tail_peer_original"])["reviewer_v2"]["original_terminal"],
        "complete_flags":parse(raw["flags_original"])["original_terminal"]}
    expected_chunks={"saved_pre_reader":"65ac59","six_shift_and_alignment":"d02776",
                     "tail_author":"2dfbdd","tail_independent_reader":"5b4ddc","complete_flags":"f8827f"}
    def saved_metadata(v):
        if isinstance(v,Decimal):
            return {"uninterpreted_metadata_decimal":str(v)}
        if isinstance(v,list):
            return [saved_metadata(x) for x in v]
        if isinstance(v,dict):
            return {k:saved_metadata(x) for k,x in v.items()}
        return v
    for role,t in original_inputs.items():
        require(t["chunk_id"]==expected_chunks[role] and t["exit_code"]==0 and t["output"]==""
                and origins[role]==saved_metadata(t),"custody: whole original terminal join "+role)
    require(origins["preproof"]=={"original_chunk":"95fb61","prior_decoder_chunk":"2198e4",
             "complete_original_roles":13,"complete_original_streams_bound":True,
             "current_reads_do_not_recreate_producer":True},"custody: fixed preproof and decoder terminal chain")
    require(report["requires_successful_external_terminal_complete_streams_and_no_failure_marker"] is True,
            "custody: external terminal still required")
    return {"original_terminal":printable(terminal),"method":AUTHOR,"recipe":AUTHOR_RECIPE,
            "whole_input_receipts":42,"all_complete_original_before_after_equal":True,
            "wide_stat_fields_preserved_as_decimal_strings":True,
            "prior_failure":{"terminal":"c3effe","exit_code":1,"complete_failure":ident(raw["failed_report"])},
            "old_methods_not_called":True}

def review(raw,manifest):
    r=parse(raw["composition_result"])
    require(r["schema"]=="heptakernel.f11-complete-conditional-saved-composition.v1",
            "review: exact composition schema")
    custody=inspect_custody(raw,r,manifest)
    p=parse(raw["proof"]);d=parse(raw["decoder"]);t=parse(raw["tail"])
    f=parse(raw["flags"]);s=parse(raw["shifts"]);old_reader=parse(raw["reader"])
    blocks,cells,source=inspect_source(raw["source"],r,p,t)
    index,edges,graph=inspect_raw(raw["object"],d,p,t,f,r)
    flags=inspect_flags(p,t,f,r,index)
    writes=inspect_writes(p,t,r,index)
    guards=inspect_guards(p,s,r,index,cells)
    contract,bridge=inspect_bridge(raw,p,old_reader,t,r)
    returns=inspect_returns(p,t,r,index,edges,contract)
    controls=r["new_metadata_refusals"]
    require(controls["count"]==5 and len(controls["cases"])==5
            and all(c["status"]=="REJECT" and type(c["reason"]) is str for c in controls["cases"]),
            "scope: saved refusals recorded only")
    require([c["name"] for c in controls["cases"]]==[
        "replace preserved expected cell with desired cell","collapse incoming RET onto saved BP",
        "omit original strong noninterference premise","omit retained success MFENCE from full raw partition",
        "claim postevent SETE reads CAS flags"],"scope: exact original metadata controls")
    scope=r["scope"]
    for key in ("earlier_proof_decoder_flags_or_reader_invocations","old_semantic_controls_reexecuted",
                "compiler_calls","target_CPU_or_emulator_calls","object_loads","guest_calls","ref_updates"):
        require(type(scope[key]) is int and scope[key]==0,"scope: original zero "+key)
    for key in ("physical_mappings_permissions_memory_types_or_nonaliasing_qualified",
                "hardware_atomicity_or_fence_ordering_observed","unconditional_f11_correctness",
                "f10_full_caller_or_scheduler_qualified","whole_Linux_qualified"):
        require(scope[key] is False,"scope: retained limit "+key)
    return {"schema":"heptakernel.f11-composition-independent-saved-review.v1","status":STATUS,
            "custody":custody,"source":source,"complete_raw_graph":graph,"ordinary_write_audit":writes,
            "flags_value_writer_joins":flags,"shift_alignment_binding":guards,
            "primitive_control_bridge":bridge,"conditional_returns":returns,
            "unchanged_original_eleven_premises":p["preconditions"],
            "complete_normal_environment":contract["environment"],
            "additional_enclosing_f10_obligation":r["additional_enclosing_f10_obligation"],
            "author_metadata_controls_observed_not_repeated":controls,
            "scope":{"saved_data_review_only":True,"author_or_old_methods_called":0,
                     "HIA_or_CPU_semantics_evaluator_called":0,"target_calls":0,"compiler_calls":0,
                     "object_loads":0,"guest_calls":0,"ref_updates":0,
                     "physical_nonaliasing_or_hardware_atomicity_qualified":False,
                     "unconditional_f11_or_f10_correctness":False},
            "limits":["This joins complete frozen evidence; it does not independently re-prove every instruction transfer.",
                      "Normal ISA completion, private-state noninterference and complete physical separation remain premises.",
                      "No shared value at return, fault completion, whole protocol or whole kernel qualification follows."]}

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-sha256",required=True)
    parser.add_argument("--manifest-sha256",required=True)
    args=parser.parse_args()
    started=time.monotonic_ns()
    before={};after={};raw={};answer=None;problem=None;detail=None;created=False
    try:
        require(sys.implementation.name=="cpython" and sys.platform=="linux" and __debug__,
                "entry: unoptimized CPython/Linux")
        require(sys.flags.isolated==sys.flags.ignore_environment==sys.flags.no_site==sys.flags.dont_write_bytecode==1
                and sys.flags.optimize==0,"entry: isolated -I -S -B")
        resource.setrlimit(resource.RLIMIT_AS,(768*1024*1024,768*1024*1024))
        resource.setrlimit(resource.RLIMIT_CPU,(30,30))
        resource.setrlimit(resource.RLIMIT_FSIZE,(8*1024*1024,8*1024*1024))
        resource.setrlimit(resource.RLIMIT_CORE,(0,0))
        resource.setrlimit(resource.RLIMIT_NOFILE,(64,64))
        os.umask(0o077)
        require(re.fullmatch("[0-9a-f]{64}",args.self_sha256) is not None
                and re.fullmatch("[0-9a-f]{64}",args.manifest_sha256) is not None,
                "entry: whole source and manifest SHA arguments")
        require(Path(__file__).absolute()==BASE/"review_f11_composition_v2.py","entry: exact fresh method path")
        for role,path,digest in (("new_method",Path(__file__).absolute(),args.self_sha256),
                                 ("manifest",BASE/"inputs.json",args.manifest_sha256)):
            for parent in reversed(path.parents):
                st=parent.lstat()
                require(stat.S_ISDIR(st.st_mode) and not stat.S_ISLNK(st.st_mode),"entry: fixed nonsymlink ancestry")
            st=path.lstat()
            require(stat.S_ISREG(st.st_mode) and stat.S_IMODE(st.st_mode)==0o600
                    and 0<st.st_size<=256*1024,"entry: bounded regular source/manifest")
            fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
            try:
                require(stat_snapshot(os.fstat(fd))==stat_snapshot(st),"entry: stable initial source/manifest descriptor")
                pieces=[];size=0
                while True:
                    b=os.read(fd,min(65536,256*1024+1-size))
                    if not b:
                        break
                    size+=len(b)
                    require(size<=256*1024,"entry: bounded full source/manifest")
                    pieces.append(b)
                initial=b"".join(pieces)
                require(stat_snapshot(os.fstat(fd))==stat_snapshot(st)==stat_snapshot(path.lstat()),
                        "entry: initial complete read unchanged")
            finally:
                os.close(fd)
            require(ident(initial)["sha256"]==digest,"entry: explicit whole source/manifest SHA")
            raw[role],before[role]=whole_read(path,ident(initial))
            require(raw[role]==initial,"entry: second complete initial read")
        manifest=parse(raw["manifest"])
        require(manifest["schema"]=="heptakernel.f11-composition-independent-review-inputs.v1",
                "manifest: fixed schema")
        inputs=manifest["inputs"]
        extras={"composition_source","composition_recipe","composition_result","composition_original",
                "composition_stdout","composition_stderr","failed_original","failed_report"}
        require(len(inputs)==49 and sum(v["bytes"] for v in inputs.values())+sum(len(v) for v in raw.values())<=MAX_TOTAL,
                "manifest: 49 bounded complete data inputs")
        require(tri(inputs["composition_source"])==AUTHOR and tri(inputs["composition_recipe"])==AUTHOR_RECIPE,
                "manifest: fixed reviewed author and recipe")
        for role,pin in inputs.items():
            require(re.fullmatch("[a-z_]+",role) is not None and pin["path"]==str(BASE/"inputs"/(role+".data")),
                    "manifest: confined new data-copy path")
            raw[role],before[role]=whole_read(pin["path"],pin)
        author_recipe=parse(raw["composition_recipe"])
        require(set(inputs)==set(author_recipe["fixed_inputs"])|extras,"manifest: exact complete fixed role set")
        for role,pin in author_recipe["fixed_inputs"].items():
            require(tri(inputs[role])==tri(pin),"manifest: unchanged whole source-stage input "+role)
        require(not OUT.exists() and not OUT.is_symlink(),"entry: fresh exclusive data directory")
        OUT.mkdir(mode=0o700);created=True
        require(stat.S_IMODE(OUT.lstat().st_mode)==0o700 and list(OUT.iterdir())==[],
                "entry: new empty private output")
        answer=review(raw,manifest)
    except BaseException as exc:
        problem={"type":type(exc).__name__,"message":str(exc)}
        detail=traceback.format_exc()

    for role,receipt in before.items():
        try:
            data,current=whole_read(receipt["path"],tri(receipt))
            require(current==receipt and data==raw[role],"postread: complete bytes/stat "+role)
            after[role]={"equal":True,"before":receipt,"after":current}
        except BaseException as exc:
            after[role]={"equal":False,"before":receipt,"error":{"type":type(exc).__name__,"message":str(exc)}}
            if problem is None:
                problem={"type":type(exc).__name__,"message":str(exc)}
                detail=traceback.format_exc()
    try:
        complete=len(before)==len(after)==51 and all(v["equal"] is True for v in after.values())
        if problem is None:
            require(complete and answer is not None,"postread: all 49 inputs plus source and manifest")
            answer["whole_input_manifest"]=tri(before["manifest"])
            answer["new_reader"]=tri(before["new_method"])
            answer["whole_input_and_reader_receipts"]=after
            answer["all_51_postreads_equal"]=True
            answer["checks_by_category"]=dict(CHECKS)
            answer["elapsed_ns"]=time.monotonic_ns()-started
            output=encoded(answer)
            result_id=write_fresh(OUT/"saved-data-review.json",output)
            require(sorted(p.name for p in OUT.iterdir())==["saved-data-review.json"],"output: no failure or extra files")
            summary={"schema":"heptakernel.f11-composition-independent-review-summary.v1","status":STATUS,
                     "report":result_id,"whole_postreads":51,"complete_postreads_equal":True,
                     "raw_instructions":334,"raw_bytes":1919,"CFG_edges":344,
                     "ordinary_write_sites":len(answer["ordinary_write_audit"]["ordinary_write_sites"]),
                     "path_flags":63,"site_flag_pairs":25,"old_methods_or_targets_called":0}
            sys.stdout.buffer.write(encoded(summary));sys.stdout.buffer.flush()
            return 0
    except BaseException as exc:
        if problem is None:
            problem={"type":type(exc).__name__,"message":str(exc)}
            detail=traceback.format_exc()
    failure={"schema":"heptakernel.f11-composition-independent-review-failure.v1","status":"FAIL",
             "first_error":problem,"complete_error":detail,"before":before,"after":after,
             "expected_whole_postreads":51,
             "all_expected_postreads_equal":len(before)==len(after)==51 and all(v["equal"] for v in after.values()),
             "checks_by_category":dict(CHECKS),"any_success_report_is_invalid":True,
             "old_author_decoder_flags_proof_target_calls":0}
    if created:
        try:
            write_fresh(OUT/"failure.json",encoded(failure))
        except BaseException as exc:
            failure["failure_write_error"]={"type":type(exc).__name__,"message":str(exc)}
    sys.stderr.buffer.write(encoded(failure));sys.stderr.buffer.flush()
    return 1

if __name__=="__main__":
    raise SystemExit(main())
