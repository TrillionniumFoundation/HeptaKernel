#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Explicit original-C/native llist qualification over owned host memory."""
from __future__ import annotations
import argparse,collections,fcntl,hashlib,json,os,platform,resource,shutil,signal,stat,struct,subprocess,sys,traceback
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('Linux llist native qualification requires assertions')
ROOT=Path(__file__).resolve().parents[1]
SUPPORT=ROOT/"tests/linux_llist_native_v1"
REFERENCE=ROOT/"tests/linux_reference/llist_v1_locked"
SOURCE_PINS={
 "correct":"c83e22a83c4d69a0496a9d40cc4c021862d2240e79333c729ce2facdd7a422cc",
 "dropped-tail-link":"f3ae3e23e95209495ba29d4dee24eac58397ed3f284018a4f0aedc39af8c951f",
 "inverted-empty":"30b4d6f2e422689f2f3a6a9682cba6ad77431be33dbb9cb73f8486724952ba84"}
REFERENCE_PINS={
 "include/linux/llist.h":(11132,"404f7c2131d420af2a88e00a47c0359b0582288d085c2598b27f403cb590d751"),
 "lib/llist.c":(2764,"cc3f97772eedd15011596149757ba517655791bebf51c8143151d6d7a7317f20")}
ABI_GIT_SHA1="bb4ee714315d215bc63108fe3ccf39b0d95be76d"
PUBLIC=["f"+str(i) for i in range(8)]
ARITIES=(3,2,1,1,2,1,1,1)
def require(value,message):
    if not value:raise ValueError(message)
def sha(raw):return hashlib.sha256(raw).hexdigest()
def git(raw):return hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()
def json_bytes(value):return (json.dumps(value,indent=2,sort_keys=True,allow_nan=False)+"\n").encode()
def version(st):return ":".join(str(x) for x in (st.st_dev,st.st_ino,st.st_size,st.st_mtime_ns,st.st_ctime_ns))
def read(path,pin=None):
    path=Path(path)
    require(path==path.resolve(strict=True),"Canonical regular file required: "+str(path))
    with os.fdopen(os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC),"rb") as f:
        before=os.fstat(f.fileno());raw=f.read();after=os.fstat(f.fileno())
    require(stat.S_ISREG(before.st_mode) and version(before)==version(after),"Input changed while read")
    row=dict(path=str(path),bytes=len(raw),sha256=sha(raw),mode=stat.S_IMODE(before.st_mode),version=version(before))
    if pin:require((len(raw),sha(raw))==tuple(pin),"Input identity differs: "+str(path))
    return raw,row
def capture(source,destination,pin=None):
    raw,row=read(source,pin)
    destination.parent.mkdir(parents=True,exist_ok=True)
    with destination.open("xb") as f:f.write(raw)
    destination.chmod(0o400);require(destination.read_bytes()==raw,"Captured bytes differ")
    return raw,dict(original=row,captured=str(destination))
def save(path,value):
    temporary=path.with_name(path.name+".pending")
    temporary.write_bytes(json_bytes(value));os.replace(temporary,path)

def elf(raw,required):
    require(raw[:6]==b"\x7fELF\x02\x01" and len(raw)>=64,"ELF64 little endian image required")
    require(struct.unpack_from("<HH",raw,16)==(3,62),"x86-64 shared image required")
    at=struct.unpack_from("<Q",raw,40)[0];stride,count,names=struct.unpack_from("<HHH",raw,58)
    require(stride==64 and 0<count<4096 and names<count and at+count*64<=len(raw),"Section table bounds")
    rows=[struct.unpack_from("<IIQQQQIIQQ",raw,at+i*64) for i in range(count)]
    def data(row):
        if row[1]==8:return b""
        require(row[4]<=len(raw) and row[5]<=len(raw)-row[4],"Section data bounds")
        return raw[row[4]:row[4]+row[5]]
    strings=data(rows[names]);sections={}
    for index,row in enumerate(rows):
        require(row[0]<len(strings) and b"\0" in strings[row[0]:],"Section name bounds")
        name=strings[row[0]:].split(b"\0",1)[0].decode()
        require(name not in sections,"Duplicate section")
        sections[name]=dict(index=index,type=row[1],address=row[3],size=row[5],link=row[6],data=data(row))
    for name in (".init",".fini",".init_array",".fini_array",".preinit_array",".rela.dyn",".rela.plt"):
        require(not sections.get(name,{}).get("size"),"Unadmitted initializer/relocation section")
    dynamic=sections.get(".dynamic",{}).get("data",b"")
    require(len(dynamic)%16==0,"Dynamic table shape")
    for at in range(0,len(dynamic),16):
        tag,value=struct.unpack_from("<QQ",dynamic,at)
        require(tag not in (1,12,13,25,26,32) or value==0,"Unadmitted dependency or initializer")
    table=sections[".dynsym"];require(table["size"]%24==0 and table["link"]<len(rows),"Symbol table bounds")
    strings=data(rows[table["link"]]);symbols={}
    for at in range(0,table["size"],24):
        name,info,other,section,value,size=struct.unpack_from("<IBBHQQ",table["data"],at)
        require(name<len(strings) and b"\0" in strings[name:],"Symbol name bounds")
        name=strings[name:].split(b"\0",1)[0].decode()
        if section and info&15==2:symbols[name]=dict(value=value,bytes=size,section=section,binding=info>>4)
    require(set(symbols)==set(required),"Complete public function set differs")
    text=sections[".text"]
    for name,row in symbols.items():
        require(row["section"]==text["index"] and row["binding"]==1 and
            text["address"]<=row["value"]<text["address"]+text["size"],"Function outside complete image text")
    return dict(bytes=len(raw),sha256=sha(raw),text_bytes=text["size"],text_sha256=sha(text["data"]),exports=symbols)
def memfd(raw,name):
    fd=os.memfd_create(name,os.MFD_CLOEXEC|os.MFD_ALLOW_SEALING);at=0
    while at<len(raw):
        n=os.write(fd,raw[at:]);require(n>0,"Short memfd write");at+=n
    seals=fcntl.F_SEAL_SEAL|fcntl.F_SEAL_SHRINK|fcntl.F_SEAL_GROW|fcntl.F_SEAL_WRITE
    require(seals==15,"Linux seal constants");fcntl.fcntl(fd,fcntl.F_ADD_SEALS,seals)
    require(fcntl.fcntl(fd,fcntl.F_GET_SEALS)==15 and os.pread(fd,len(raw),0)==raw,"Sealed image readback")
    return fd

def pointer_id(value,layout,allow_null=True):
    if value==0 and allow_null:return None
    base=layout["node_address"];stride=layout["node_stride"]
    require(base<=value<base+layout["nodes"]*stride and (value-base)%stride==0,"Unowned node pointer in evidence")
    return (value-base)//stride
def records(path,words):
    raw,_=read(path);require(len(raw)%(8*words)==0,"Binary trace extent")
    return list(struct.iter_unpack("<"+"Q"*words,raw))
def normalized(raw,layout):
    h=layout["head_mapping_bytes"];n=layout["node_mapping_bytes"]
    require(len(raw)==h+n,"Complete maps extent")
    result=bytearray(raw);hp=layout["head_prefix_bytes"];np=layout["node_prefix_bytes"]
    owned=True
    for at in [hp,hp+8]+[h+np+i*128 for i in range(layout["nodes"])]:
        value=struct.unpack_from("<Q",result,at)[0]
        try:
            index=pointer_id(value,layout);struct.pack_into("<Q",result,at,0 if index is None else index+1)
        except ValueError:owned=False
    return bytes(result),owned
def payloads(raw,layout):
    h=layout["head_mapping_bytes"];hp=layout["head_prefix_bytes"];np=layout["node_prefix_bytes"]
    require(raw[:hp]==b"\xa5"*hp and raw[h:h+np]==b"\xb0"*np,"Persisted mapping canaries differ")
    return b"".join(raw[h+np+i*128+8:h+np+(i+1)*128] for i in range(layout["nodes"]))
def args_for(step,layout,last):
    result=[]
    for value in step["args"]:
        if isinstance(value,int):result.append(layout["node_address"]+value*128)
        elif value=="head0":result.append(layout["head_address"])
        elif value=="head1":result.append(layout["head_address"]+8)
        elif value=="last":result.append(last)
        elif value=="null":result.append(0)
        else:raise ValueError("Unknown declared argument")
    return result+[0]*(3-len(result))
def verify_sequential(folder,schedule,summary):
    layouts=json.loads((folder/"sequential-layout.json").read_bytes())
    require(layouts["program_steps"]==len(schedule["steps"]),"Compiled schedule length differs")
    sides=("reference","candidate");layout=[layouts[x] for x in sides]
    sizes=[x["head_mapping_bytes"]+x["node_mapping_bytes"] for x in layout]
    require(sizes[0]==sizes[1] and all(x["nodes"]==24 and x["node_stride"]==128 for x in layout),"Sequential geometry differs")
    lines=[json.loads(s) for s in (folder/"journal.jsonl").read_text().splitlines()]
    seq=[r for r in lines if r["stage"].startswith(("reference-call","candidate-call"))]
    by_step=collections.defaultdict(list)
    for row in seq:by_step[row["step"]].append(row)
    last=[0,0];counts=[collections.Counter(),collections.Counter()];calls=controls=0;failure=None
    first_baseline=None;previous=None;processed_calls=set()
    for index,step in enumerate(schedule["steps"]):
        path=folder/("sequential-%03u.maps.bin"%index)
        if not path.exists():break
        raw,_=read(path);require(len(raw)==2*sum(sizes),"Complete before/after mapping file extent")
        pre=[raw[:sizes[0]],raw[sizes[0]:sum(sizes)]]
        post=[raw[sum(sizes):sum(sizes)+sizes[0]],raw[sum(sizes)+sizes[0]:]]
        if previous is not None:require(pre==previous,"Native state continuity broken")
        if first_baseline is None:first_baseline=[payloads(pre[j],layout[j]) for j in range(2)]
        for j in range(2):
            require(payloads(pre[j],layout[j])==first_baseline[j],"Incoming complete payload changed")
        norms_before=[normalized(pre[j],layout[j]) for j in range(2)]
        require(all(v[1] for v in norms_before) and norms_before[0][0]==norms_before[1][0],"Incoming source/subject complete states differ")
        norms_after=[normalized(post[j],layout[j]) for j in range(2)]

        require(norms_after[0][1],"Original C left unowned link")
        require(payloads(post[0],layout[0])==first_baseline[0],"Original C changed complete payload")
        try:candidate_payload_ok=payloads(post[1],layout[1])==first_baseline[1]
        except ValueError:candidate_payload_ok=False
        if step["kind"]=="private_batch_setup":
            require(not by_step[index],"Private setup contains native call")
            expected=bytearray(norms_before[0][0]);h=layout[0]["head_mapping_bytes"];np=layout[0]["node_prefix_bytes"]
            for j,node in enumerate(step["nodes"]):
                value=step["nodes"][j+1]+1 if j+1<len(step["nodes"]) else 0
                struct.pack_into("<Q",expected,h+np+node*128,value)
            require(candidate_payload_ok and all(v[1] and v[0]==bytes(expected) for v in norms_after),"Private setup changed undeclared bytes")
            controls+=1;previous=post;continue
        require(step["kind"]=="call","Unknown frozen step")
        rows=by_step[index];processed_calls.add(index)
        require([r["stage"] for r in rows]==["reference-call-start","reference-call-return","candidate-call-start","candidate-call-return"],"Actual call trace is incomplete or reordered")
        returned=[];op=step["operation"]
        for side in range(2):
            expected_args=args_for(step,layout[side],last[side])
            start,end=rows[2*side:2*side+2]
            require(start["operation"]==end["operation"]=="f"+str(op) and start["arguments"]==end["arguments"]==expected_args,"Actual arguments differ from frozen owned-fixture sequence")
            counts[side][op]+=1;returned.append(end["result"])
        calls+=1
        if op in (2,3,5,7):
            reference_result=pointer_id(returned[0],layout[0])
            try:candidate_result=pointer_id(returned[1],layout[1]);valid_result=True
            except ValueError:candidate_result=None;valid_result=False
        else:reference_result,candidate_result=returned;valid_result=True
        scalar_equal=valid_result and reference_result==candidate_result
        memory_equal=candidate_payload_ok and norms_after[1][1] and norms_after[0][0]==norms_after[1][0]
        if not scalar_equal or not memory_equal:
            failure=dict(kind="SCALAR_MISMATCH" if not scalar_equal else "COMPLETE_MEMORY_MISMATCH",
                operation=op,program_step=index,case_name=step["name"])
            break
        if op in (2,3,5,7):last=returned
        previous=post
    require({i for i,rows in by_step.items() if rows}==processed_calls,"Extra or missing sequential call trace")
    expected_count=summary["sequential_calls_returned_per_side"]
    require(calls==expected_count and controls==summary["private_data_controls"],"Sequential actual counts differ")
    require([counts[0][i] for i in range(8)]==summary["sequential_reference_export_counts"] and
        [counts[1][i] for i in range(8)]==summary["sequential_candidate_export_counts"],"Sequential export counts differ")
    if failure:
        require(summary["status"]=="FUNCTIONAL_DIFFERENCE" and all(summary["failure"][k]==failure[k] for k in ("kind","operation","program_step")),"First independently observed difference disagrees")
        require(len(list(folder.glob("sequential-*.maps.bin")))==failure["program_step"]+1,"Execution continued past first difference")
    else:
        require(calls==schedule["sequential_calls"] and controls==schedule["private_data_controls"],"Incomplete successful sequential program")
    return dict(status="DIFFERENCE" if failure else "PASS",calls_per_side=calls,data_controls=controls,
        failure=failure,complete_before_after_maps_read_back=True,source_argument_sequence_checked=True)

def verify_phase(folder,side,number,declaration):
    stem="concurrent-%d-%s"%(number,side)
    layout=json.loads((folder/(stem+".layout.json")).read_bytes())
    result=json.loads((folder/(stem+".result.json")).read_bytes())
    memory=layout["memory"];nodes=declaration["nodes"];consumers=declaration["consumers"]
    require(result["status"]=="PASS" and result["side"]==side and result["phase"]==number,
        "Concurrent phase result differs")
    require(layout["name"]==result["name"]==declaration["name"] and
        layout["producers"]==result["producers"]==4 and
        layout["consumers"]==result["consumers"]==consumers and
        layout["consumer_operation"]==declaration["consumer_operation"] and
        memory["nodes"]==nodes==4096 and memory["node_stride"]==128,
        "Concurrent phase geometry differs")
    require(layout["node_reuse_during_phase"] is False and layout["call_record_bytes"]==64 and
        layout["node_record_bytes"]==24 and layout["initial_payload_poison"]==204 and
        layout["payload_bytes_initialized_before_publication"]==120,"Concurrent trace contract differs")
    before,_=read(folder/(stem+".before.maps.bin"))
    after,_=read(folder/(stem+".after.maps.bin"))
    baseline,_=read(folder/(stem+".expected-node-payloads.bin"))
    require(len(baseline)==nodes*128,"Complete published-payload baseline extent")
    require(normalized(before,memory)[1] and normalized(after,memory)[1],"Concurrent unowned link")
    h=memory["head_mapping_bytes"];hp=memory["head_prefix_bytes"];np=memory["node_prefix_bytes"]
    require(before[hp:hp+16]==after[hp:hp+16]==bytes(16),"Concurrent heads are not empty at phase boundary")
    require(payloads(before,memory)==b"\xcc"*(nodes*120),"Initial payload was not poisoned")
    require(payloads(after,memory)==b"".join(baseline[i*128+8:(i+1)*128] for i in range(nodes)),
        "Complete post-publication payload differs")
    require(all(before[h+np+i*128:h+np+i*128+8]==bytes(8) and baseline[i*128:i*128+8]==bytes(8)
        for i in range(nodes)),"Initial next words differ")
    require(len(result["threads"])==4+consumers,"Concurrent thread count")
    observed={};published=[];batches=[];counts=collections.Counter();thread_counts=[]
    for thread in range(4+consumers):
        tr=result["threads"][thread]
        require(tr["index"]==thread and tr["producer"]==(thread<4),"Concurrent thread identity")
        calls=records(folder/(stem+".thread-%d.calls.bin"%thread),8)
        seen=records(folder/(stem+".thread-%d.nodes.bin"%thread),3)
        require(len(calls)==tr["returned_calls"] and len(seen)==tr["observed_nodes"],"Thread actual trace count")
        by_call=collections.defaultdict(list)
        for ordinal,(sequence,node,next_pointer) in enumerate(seen):
            require(sequence<len(calls) and node<nodes and node not in observed,"Duplicate or out-of-range observed node")
            pointer_id(next_pointer,memory)
            by_call[sequence].append((node,next_pointer))
            observed[node]=(thread,sequence,len(by_call[sequence])-1,ordinal)
        per_thread=collections.Counter();previous_end=0;thread_published=0
        for serial,(sequence,op,a,b,c,value,start,end) in enumerate(calls):
            require(sequence==serial and start>0 and previous_end<=start<=end,"Thread call serial/time order")
            previous_end=end;per_thread[op]+=1;counts[op]+=1
            observations=by_call[serial]
            if thread<4:
                require(op in (0,1) and value in (0,1) and not observations,"Producer operation/result differs")
                first=pointer_id(a,memory,False)
                if op==1:
                    require(b==memory["head_address"] and c==0,"Producer single-node arguments")
                    batch=[first]
                else:
                    last=pointer_id(b,memory,False)
                    require(c==memory["head_address"] and 2<=last-first+1<=8,"Producer batch arguments")
                    batch=list(range(first,last+1))
                require(all(thread*1024<=node<(thread+1)*1024 for node in batch),"Producer owned range")
                published.extend(batch);batches.append(batch);thread_published+=len(batch)
            else:
                require(op==declaration["consumer_operation"] and a==memory["head_address"] and b==c==0,
                    "Unadmitted concurrent remover")
                first=pointer_id(value,memory)
                if first is None:require(not observations,"Empty removal observed nodes")
                else:
                    require(observations and observations[0][0]==first,"Returned first node differs from observation")
                    if op==3:require(len(observations)==1,"Single removal observed multiple nodes")
                    else:
                        for at,(_,next_pointer) in enumerate(observations):
                            expected=memory["node_address"]+observations[at+1][0]*128 if at+1<len(observations) else 0
                            require(next_pointer==expected,"Detached chain observation order differs")
        require(thread_published==tr["published_nodes"] and [per_thread[i] for i in range(8)]==tr["operation_counts"],
            "Thread aggregate count differs")
        thread_counts.append(dict(index=thread,returned_calls=len(calls),observed_nodes=len(seen),published_nodes=thread_published))

    require(len(published)==nodes and set(published)==set(range(nodes)) and set(observed)==set(range(nodes)),
        "Published/observed node conservation or uniqueness differs")
    owners_raw,_=read(folder/(stem+".seen.bin"))
    require(len(owners_raw)==nodes*4,"Seen-owner complete extent")
    owners=[x[0] for x in struct.iter_unpack("<I",owners_raw)]
    require(all(owners[node]==observed[node][0]+1 for node in range(nodes)),"Persisted node owners differ")
    for batch in batches:
        rows=[observed[node] for node in batch]
        if declaration["consumer_operation"]==2:
            require(all(row[:2]==rows[0][:2] and row[2]==rows[0][2]+i for i,row in enumerate(rows)),
                "Atomic batch split or reversed within del_all chain")
        else:
            require(all(row[0]==4 for row in rows) and all(rows[i-1][1]<rows[i][1] for i in range(1,len(rows))),
                "Single consumer observed a batch out of order")
    require(result["nodes"]==result["published_nodes"]==result["observed_nodes"]==nodes and
        result["returned_calls"]==[counts[i] for i in range(8)] and result["first_error"] is None,
        "Phase aggregate differs from full call/node records")
    for name in ("unique_complete_node_set","complete_payloads_and_canaries","heads_empty","all_links_owned",
        "all_threads_joined_before_release","every_call_recorded","text_unchanged"):
        require(result[name] is True,"Missing phase invariant: "+name)
    return dict(status="PASS",phase=number,side=side,name=declaration["name"],nodes=nodes,
        returned_calls=sum(counts.values()),operation_counts=[counts[i] for i in range(8)],
        threads=thread_counts,complete_maps_and_payloads_read_back=True,
        all_nodes_published_and_observed_exactly_once=True,batch_order_read_back=True)

def verify_driver(folder,schedule,variant,images):
    summary=json.loads((folder/"summary.json").read_bytes())
    require(summary["schema"]=="heptakernel.linux-llist-native-driver.v1","Driver summary schema")
    seq=verify_sequential(folder,schedule,summary)
    phases=[]
    if variant=="correct":
        require(summary["status"]=="PASS" and summary["failure"] is None and
            summary["completed_concurrency_phases"]==4 and seq["status"]=="PASS",
            "Correct candidate did not complete every declared phase")
        for number,declaration in enumerate(schedule["concurrency"]):
            for side in ("reference","candidate"):phases.append(verify_phase(folder,side,number,declaration))
    else:
        expected=schedule["control_expected_failures"][variant]
        require(seq["failure"] and all(seq["failure"][key]==value for key,value in expected.items()) and
            summary["completed_concurrency_phases"]==0 and summary["status"]=="FUNCTIONAL_DIFFERENCE",
            "Control did not expose its precise expected first difference")
        expected_step=next(i for i,step in enumerate(schedule["steps"]) if step["name"]==expected["case_name"])
        require(seq["failure"]["program_step"]==expected_step and seq["calls_per_side"]==
            sum(step["kind"]=="call" for step in schedule["steps"][:expected_step+1]),
            "Control returned-call count differs from first counterexample")
        require(not list(folder.glob("concurrent-*")),"Control continued beyond first sequential difference")
    for side,total_name in (("reference","reference_c_calls_returned"),("candidate","candidate_native_calls_returned")):
        counts=list(summary["sequential_"+side+"_export_counts"])
        for phase in phases:
            if phase["side"]==side:counts=[a+b for a,b in zip(counts,phase["operation_counts"])]
        require(counts==summary[side+"_export_counts"] and sum(counts)==summary[total_name],"Actual aggregate call counts differ")
    require(summary["actual_return_count_known"] is True and summary["pending_call"] is None and
        summary["guest_executions"]==0 and summary["runtime_integrated"] is False and
        summary["full_linux_acceptance"]=="HOLD","Driver scope/count declaration differs")
    for flag in ("all_created_threads_joined","no_nodes_freed_before_join",
        "sequential_reference_and_candidate_mappings_disjoint","complete_images_unchanged"):
        require(summary[flag] is True,"Missing complete-driver invariant: "+flag)
    loaded=json.loads((folder/"loaded-images.json").read_bytes())
    require(loaded["memfd_seal_mask"]==15 and len(loaded["images"])==2,"Loaded-image receipt")
    for row,side in zip(loaded["images"],("reference","candidate")):
        require(row["side"]==side and row["bytes"]==images[side]["bytes"] and
            row["text_bytes"]==images[side]["text_bytes"] and len(row["exports"])==8 and
            all(isinstance(v,int) and v>0 for v in row["exports"]),"Loaded-image full extent/export receipt")
    return dict(status="PASS",variant=variant,native_qualified=variant=="correct",sequential=seq,phases=phases,
        candidate_native_calls_returned=summary["candidate_native_calls_returned"],
        reference_c_calls_returned=summary["reference_c_calls_returned"],
        candidate_export_counts=summary["candidate_export_counts"],reference_export_counts=summary["reference_export_counts"],
        persisted_raw_evidence_read_back=True,new_native_calls_during_readback=0)

def admit_build(report,library_path,keep):
    require(report["schema"]=="heptakernel.linux-llist-build.v1" and report["status"]=="PASS" and
        report["hia_compiler_invocations"]==2 and report["native_subject_calls"]==0 and
        report["guest_executions"]==0 and report["default_runtime_adopted"] is False and
        report["full_linux_acceptance"]=="HOLD","Build is not the required complete static qualification")
    require(report["public_exports"]==PUBLIC and report["locked_cmpxchg_sites"]==13,"Build interface/site count")
    def get(row,label):
        return keep(Path(row["path"]),"build-proof/"+label,(row["bytes"],row["sha256"]))
    pairs={"source_input":report["source_input"],"builder_input":report["builder_input"],
        "original_validator":report["original_validator"],"original_lock":report["original_lock"],
        "qualification_report":report["qualification_report"]}
    pairs.update({"qualification_artifacts/"+key:value for key,value in report["qualification_artifacts"].items()})
    frozen={}
    for label,pair in pairs.items():
        a=get(pair["original"],label+"/original")
        b=get(pair["retained"],label+"/retained")
        require(a==b,"Build original/retained bytes differ: "+label);frozen[label]=a
    source=frozen["source_input"]
    variants=[name for name,digest in SOURCE_PINS.items() if sha(source)==digest]
    require(len(variants)==1,"Candidate source is outside the three frozen qualifications")
    require(sha(frozen["builder_input"])=="c8cd9c1f56922dd91d5cef51e1394c7682785c5e60dd4136948f53b755f2a677",
        "Original builder differs")
    require(get(report["source"],"source-receipt")==source and
        get(report["compiler_stdin"],"compiler-stdin")==source,"Compiler stdin/source differs")
    compiler=get(report["compiler"],"compiler")
    require(sha(compiler)==report["compiler_qualification"]["artifacts"]["compiler-rebuilt-2"] and
        compiler==frozen["qualification_artifacts/compiler-rebuilt-2"],"Admitted compiler differs")
    obj=get(report["object"],"object")
    library=get(report["library"],"library")
    require(Path(report["library"]["path"])==library_path,"Requested library is not the completed build output")
    commands=report["commands"]
    require([c["label"] for c in commands]==["compile-0","compile-1","undefined","object-disassembly",
        "link","library-exports","library-text"],"Build command sequence differs")
    outputs={}
    for command in commands:
        label=command["label"]
        require(command["started"] is True and command["exit_code"]==0 and command["timed_out"] is False,
            "Build command did not return successfully: "+label)
        outputs[label]={channel:get(command[channel],"commands/"+label+"."+channel) for channel in ("stdout","stderr")}
        if label.startswith("compile-"):
            require(command["argv"]==[report["compiler"]["path"]] and command["environment"]=={"PATH":""} and
                command["stdin"]==report["compiler_stdin"],"HIA compile invocation differs")
    require(outputs["compile-0"]["stdout"]==outputs["compile-1"]["stdout"]==obj,"Both fresh compile outputs/object differ")
    require(outputs["undefined"]["stdout"]==b"","Object has unresolved imports")
    library_text=get(report["library_text"],"library-text")
    image=elf(library,PUBLIC)
    require((len(library_text),sha(library_text))==(image["text_bytes"],image["text_sha256"]),
        "Full image text differs from build capture")
    for name,row in report["tools"].items():get(row,"tools/"+name)
    return source,library,variants[0],image

def child_limits():
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    resource.setrlimit(resource.RLIMIT_STACK,(8*1024*1024,8*1024*1024))

def run_command(label,argv,output,report,save_report,*,native=False,pass_fds=()):
    row=dict(label=label,argv=list(map(str,argv)),cwd=str(output),started=False,exit_code=None,
        timeout_seconds=120 if native else 60,timed_out=False,
        environment={"PATH":"/usr/bin:/bin","LC_ALL":"C","LANG":"C"})
    report["commands"].append(row);save_report()
    try:
        process=subprocess.Popen(row["argv"],cwd=output,stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,stderr=subprocess.PIPE,env=row["environment"],pass_fds=pass_fds,
            start_new_session=True,preexec_fn=child_limits if native else None)
        row["started"]=True
        if native:
            report["native_driver_invocations"]+=1
            report["actual_return_count_known"]=False
            report["candidate_native_calls_returned"]=None
            report["reference_c_calls_returned"]=None
        else:report["c_compiler_invocations"]+=1
        save_report()
        try:stdout,stderr=process.communicate(timeout=row["timeout_seconds"])
        except subprocess.TimeoutExpired:
            row["timed_out"]=True
            os.killpg(process.pid,signal.SIGKILL);stdout,stderr=process.communicate()
        row["exit_code"]=process.returncode
        for channel,raw in (("stdout",stdout),("stderr",stderr)):
            path=output/(label+"."+channel)
            with path.open("xb") as stream:stream.write(raw)
            row[channel]=read(path)[1]
        save_report()
        require(not row["timed_out"],"Command exceeded retained deadline: "+label)
        if not native:require(process.returncode==0,"C compilation failed: "+label)
        return row,stdout,stderr
    except OSError as error:
        row["launch_error"]=repr(error);save_report();raise

def validate_schedule(schedule,header):
    require(schedule["schema"]=="heptakernel.linux-llist-native-schedule.v1" and
        schedule["sequential_calls"]==51 and schedule["private_data_controls"]==2 and
        len(schedule["steps"])==53 and schedule["sequential_nodes"]==24 and
        schedule["node_stride"]==128 and schedule["head_count"]==2,"Frozen schedule geometry")
    special={"head0":"ARG_HEAD0","head1":"ARG_HEAD1","null":"ARG_NULL","last":"ARG_LAST"}
    rows=["/* SPDX-License-Identifier: GPL-2.0-only */",
        "/* Generated once from the frozen scenario-plan.json, never from native output. */",
        "static const struct program_step PROGRAM[] = {"]
    for step in schedule["steps"]:
        name=step["name"]
        require(name and all(c in "abcdefghijklmnopqrstuvwxyz0123456789-" for c in name),"Schedule label")
        if step["kind"]=="call":
            op=step["operation"];require(0<=op<8 and len(step["args"])==ARITIES[op],"Schedule ABI arity")
            args=[]
            for value in step["args"]:
                if type(value) is int:
                    require(0<=value<24,"Schedule owned node");args.append(str(value))
                else:require(value in special,"Schedule special argument");args.append(special[value])
            args+=["ARG_NULL"]*(3-len(args))
            rows.append(' {0,%d,"%s",{%s},0,{0}},'%(op,name,",".join(args)))
        else:
            require(step["kind"]=="private_batch_setup" and 1<=len(step["nodes"])<=8 and
                all(type(v) is int and 0<=v<24 for v in step["nodes"]) and
                len(set(step["nodes"]))==len(step["nodes"]),"Private batch declaration")
            rows.append(' {1,0,"%s",{0},%d,{%s}},'%(name,len(step["nodes"]),",".join(map(str,step["nodes"]))))
    rows+=["};","#define PROGRAM_COUNT (sizeof(PROGRAM)/sizeof(PROGRAM[0]))"]
    require(("\n".join(rows)+"\n").encode()==header,"Compiled C schedule does not match frozen readable plan")
    require(schedule["concurrency"]==[
        dict(name="mpsc-del-first",producers=4,consumers=1,nodes=4096,consumer_operation=3),
        dict(name="mpmc-del-all",producers=4,consumers=4,nodes=4096,consumer_operation=2)],
        "Concurrent Linux remover combinations differ")

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build-report",required=True,type=Path)
    parser.add_argument("--library",required=True,type=Path)
    parser.add_argument("--output",required=True,type=Path)
    parser.add_argument("--cc",default="gcc")
    args=parser.parse_args()
    output=args.output.resolve()
    require(not output.exists() and not output.is_relative_to(ROOT),"Fresh evidence directory outside source tree required")
    output.mkdir(parents=True,exist_ok=False)
    report=dict(schema="heptakernel.linux-llist-native-qualification.v1",status="FAIL",native_qualified=False,
        commands=[],hia_compiler_invocations=0,c_compiler_invocations=0,native_driver_invocations=0,
        candidate_native_calls_returned=0,reference_c_calls_returned=0,actual_return_count_known=True,
        guest_executions=0,runtime_integrated=False,full_linux_acceptance="HOLD",
        concurrency_scope="Linux x86-64 owned host RAM; original C GNU atomics environment; no node reuse",
        exclusions=["all-architecture LKMM proof","NMI qualification","mixed concurrent remover forms",
            "allocator reclamation","kernel runtime integration","full Linux rewrite acceptance"])
    report_path=output/"report.json";frozen={};captured={};fds=[]
    def save_report():save(report_path,report)
    def keep(path,relative,pin=None):
        path=path.resolve(strict=True)
        raw,row=capture(path,output/"inputs"/relative,pin)
        original=row["original"]
        if str(path) in frozen:require(frozen[str(path)]==original,"Input changed between captures")
        frozen[str(path)]=original;captured[relative]=row
        return raw
    save_report()
    try:
        require(platform.system()=="Linux" and platform.machine()=="x86_64" and
            sys.byteorder=="little" and struct.calcsize("P")==8 and sys.flags.optimize==0 and __debug__,
            "Unoptimized Linux x86-64 LP64 interpreter required")
        report["host"]=dict(system=platform.system(),machine=platform.machine(),release=platform.release(),
            python=sys.version,python_executable=str(Path(sys.executable).resolve()),byteorder=sys.byteorder)
        build_raw=keep(args.build_report,"build-report.json")
        build=json.loads(build_raw)
        library_path=args.library.resolve(strict=True)
        source,candidate,variant,candidate_image=admit_build(build,library_path,keep)
        report["variant"]=variant
        report["admitted_completed_build"]=dict(report_sha256=sha(build_raw),source_sha256=sha(source),
            hia_compiler_invocations=2,build_native_subject_calls=0,library=candidate_image,
            fresh_native_runner_hia_compiler_invocations=0)
        abi_raw=keep(ROOT/"compatibility/linux-llist-v1-abi.json","source-tree/compatibility/linux-llist-v1-abi.json")
        require(len(abi_raw)==4856 and git(abi_raw)==ABI_GIT_SHA1,"Clarified caller-contract ABI differs")
        report["caller_contract"]=dict(bytes=len(abi_raw),sha256=sha(abi_raw),git_blob_sha1=git(abi_raw))
        for relative,pin in REFERENCE_PINS.items():
            keep(REFERENCE/relative,"source-tree/tests/linux_reference/llist_v1_locked/"+relative,pin)
        support_files=sorted(path for path in SUPPORT.rglob("*") if path.is_file())
        require(len(support_files)==10 and not any(path.is_symlink() for path in support_files),"Frozen support file set")
        for path in support_files:keep(path,"source-tree/"+str(path.relative_to(ROOT)))
        keep(Path(__file__),"source-tree/tests/test_linux_llist_v1.py")
        source_tree=output/"inputs/source-tree"
        support=source_tree/"tests/linux_llist_native_v1"
        reference=source_tree/"tests/linux_reference/llist_v1_locked"
        schedule=json.loads((support/"scenario-plan.json").read_bytes())
        validate_schedule(schedule,(support/"scenario_plan.h").read_bytes())
        report["schedule"]=dict(bytes=len((support/"scenario-plan.json").read_bytes()),
            sha256=sha((support/"scenario-plan.json").read_bytes()),sequential_calls=51,private_data_controls=2,
            concurrency_modes=[r["name"] for r in schedule["concurrency"]])
        cc=Path(shutil.which(args.cc) or args.cc).resolve(strict=True)
        keep(cc,"tools/c-compiler")
        reference_library=output/"reference.so";driver=output/"native-driver"
        run_command("compile-reference",[cc,"-std=gnu11","-O2","-fPIC","-fno-strict-aliasing",
            "-fno-stack-protector","-shared","-nostdlib","-Wl,-Bsymbolic,--no-undefined,-z,noexecstack",
            "-I"+str(support/"reference_shim"),"-I"+str(reference/"include"),
            reference/"lib/llist.c",support/"reference_transport.c","-o",reference_library],
            output,report,save_report)
        run_command("compile-driver",[cc,"-std=gnu11","-O2","-Wall","-Wextra","-Werror","-fno-strict-aliasing",
            "-pthread",support/"native_driver.c","-ldl","-o",driver],output,report,save_report)
        reference_raw,reference_identity=read(reference_library)
        reference_image=elf(reference_raw,["ref_f"+str(i) for i in range(8)]+
            ["llist_del_first","llist_del_first_this","llist_reverse_order"])
        driver_raw,driver_identity=read(driver)
        report["compiled_c_transport"]=dict(reference=reference_identity,driver=driver_identity,
            reference_image=reference_image,original_c_bodies_unmodified=True)
        images=dict(candidate=candidate_image,reference=reference_image)
        fds=[memfd(candidate,"heptakernel-llist-candidate"),memfd(reference_raw,"heptakernel-llist-original-c")]
        row,stdout,stderr=run_command("native",[driver,"/proc/self/fd/"+str(fds[0]),
            "/proc/self/fd/"+str(fds[1]),output/"driver"],output,report,save_report,native=True,pass_fds=tuple(fds))
        summary_path=output/"driver/summary.json"
        if summary_path.exists():
            summary=json.loads(summary_path.read_bytes())
            report["actual_return_count_known"]=summary.get("actual_return_count_known") is True
            for name in ("candidate_native_calls_returned","reference_c_calls_returned"):
                report[name]=summary.get(name)
            save_report()
        require(row["exit_code"]==(0 if variant=="correct" else 1),
            "Native launch/transport/crash is not an expected functional outcome")
        require(stderr==b"","Native transport emitted stderr")
        summary=json.loads(summary_path.read_bytes())
        require(json.loads(stdout)==summary,"Terminal stdout differs from exact persisted driver summary")
        readback=verify_driver(output/"driver",schedule,variant,images)
        save(output/"readback.json",readback);report["independent_persisted_readback"]=readback
        require(read(reference_library)[0]==reference_raw and read(driver)[0]==driver_raw,"Compiled C output changed")
        require(all(os.pread(fd,len(raw),0)==raw and fcntl.fcntl(fd,fcntl.F_GET_SEALS)==15
            for fd,raw in zip(fds,(candidate,reference_raw))),"Sealed complete image changed")
        require(all(read(Path(path))[1]==identity for path,identity in frozen.items()),"Captured original input/tool changed")
        report["native_qualified"]=variant=="correct"
        report["status"]="PASS" if variant=="correct" else "CONTROL_REJECTED_PASS"
        report["candidate_functional_result"]=summary["status"]
        report["first_counterexample"]=readback["sequential"]["failure"]
        report["all_original_inputs_unchanged"]=True
    except BaseException as error:
        report["error"]=repr(error);report["traceback"]=traceback.format_exc()
        report["native_qualified"]=False
    finally:
        for fd in fds:os.close(fd)
        report["captured_inputs"]=captured
        inventory=[]
        for path in sorted(output.rglob("*")):
            if path.is_file() and path not in (report_path,output/"artifact-index.json"):
                _,row=read(path);row["relative"]=str(path.relative_to(output));inventory.append(row)
        save(output/"artifact-index.json",dict(schema="heptakernel.linux-llist-native-artifacts.v1",files=inventory))
        report["artifact_index"]=read(output/"artifact-index.json")[1]
        save_report()
    print(json.dumps({key:report.get(key) for key in ("status","variant","native_qualified",
        "hia_compiler_invocations","c_compiler_invocations","native_driver_invocations",
        "candidate_native_calls_returned","reference_c_calls_returned","actual_return_count_known")},sort_keys=True))
    return 0 if report["status"] in ("PASS","CONTROL_REJECTED_PASS") else 1

if __name__=="__main__":
    raise SystemExit(main())
