#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Data-only cold/bitmap/anonymous replay using independent integer/set models."""
from __future__ import annotations
import argparse
import contextlib
import gzip
import hashlib
import io
import json
import math
from pathlib import Path, PurePosixPath
import struct
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit("Lifecycle replay requires assertions")
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"tests"),str(ROOT/"tools")]
import test_disk_boot_memory as boot_model
import test_disk_init_memory_start as memory_model
import test_disk_init_anon_coordinator as anon_model
import test_disk_init_anon_model as page_model
import test_disk_init_anon_ownership as ownership_model
from virtio_blk_legacy_support import elf as image_elf
from hia_link_scalar_support import elf as object_elf

SCHEMA="heptakernel.disk-init-bitmap-anon-lifecycle-replay.v1"
U64=(1<<64)-1
PAGE,STATE_BYTES=4096,77920
CONTEXT_AT,CONTEXT_BYTES=12288,40960
METADATA_AT,POOL_AT,CLAIM_AT,COUNTERS_AT=16384,53248,65600,77888
VA,GUARD=0x40200000,0x9192939495969798
TABLE_NAMES=("pml4","pdpt","kernel_pd","kernel_pt","user_pd","user_pt")
REQUESTS=((0,9,0,12288,3,34,U64,0),(0,10,VA,12288,1,34,U64,0),
          (0,10,VA,12288,3,34,U64,0),(0,11,VA+PAGE,PAGE,3,34,U64,0),
          (0,9,0,PAGE,3,34,U64,0),(0,11,VA,12288,3,34,U64,0))
PAGE_INVENTORY={4:((0,1,2),(0,1,2,3)),5:((0,1,2),(4,5)),
                6:((0,1,2),(4,5)),7:((0,2),(4,5)),8:((1,),(0,1,2,3))}
MATRIX={(board,memory) for board in ("pc","q35") for memory in (8,16,32,64)}


def require(condition,message):
    if not condition:raise AssertionError(message)


def words(*values):return struct.pack("<"+"Q"*len(values),*(value&U64 for value in values))
def get(raw,offset):return struct.unpack_from("<Q",raw,offset)[0]


def same(actual,expected,label):
    require(len(actual)==len(expected),(label,"length",len(actual),len(expected)))
    if actual!=expected:
        at=next(i for i,(left,right) in enumerate(zip(actual,expected)) if left!=right)
        raise AssertionError((label,"byte",at,actual[at],expected[at]))


@contextlib.contextmanager
def no_execution():
    active=[True]
    def audit(event,arguments):
        if active[0] and event in ("subprocess.Popen","ctypes.dlopen","ctypes.dlsym",
                                  "os.system","os.exec","os.posix_spawn","os.fork","os.forkpty"):
            raise AssertionError(("data-only replay attempted execution",event))
    sys.addaudithook(audit)
    try:yield
    finally:active[0]=False


class Reader:
    def __init__(self,raw):
        require(isinstance(raw,bytes) and len(raw)<=16*1024*1024,"bounded byte trace required")
        self.raw,self.at=raw,0
    def take(self,count):
        require(type(count) is int and 0<=count<=len(self.raw)-self.at,("truncated trace",self.at,count))
        result=self.raw[self.at:self.at+count];self.at+=count
        return result
    def words(self,count):return struct.unpack("<"+"Q"*count,self.take(count*8))
    def sparse(self,size):
        require(size%PAGE==0 and 0<=size<=0x5df000,"sparse root extent")
        pages=[]
        for _ in range(size//PAGE):
            flag=self.take(1)
            require(flag in (b"\x00",b"\x01"),"sparse page tag")
            raw=bytes(PAGE) if flag==b"\x00" else self.take(PAGE)
            require(flag==b"\x00" or any(raw),"noncanonical zero sparse page")
            pages.append(raw)
        return b"".join(pages)


def decode_trace(raw):
    r=Reader(raw)
    require(r.take(8)==b"HKANON01","trace header")
    request=r.take(32);low_bytes,extra_bytes=r.words(2);kernel_end=get(request,24)
    require(low_bytes==1048576 and 0x100000<kernel_end<=0x400000 and kernel_end%PAGE==0,"physical root geometry")
    require(extra_bytes==0x5df000-kernel_end,"extra physical root extent")
    low,extra=r.sparse(low_bytes),r.sparse(extra_bytes)
    steps,pages,order=[],[],[]
    while True:
        start=r.at;magic=r.take(8)
        if magic==b"HKSTEP01":
            index,kind,status,phase_before,phase_after=r.words(5)
            require(index==kind==len(steps) and index<10,"step order/kind")
            row=dict(index=index,kind=kind,status=status,phase_before=phase_before,phase_after=phase_after)
            offsets=dict(record=start,status=start+24,phase_before=start+32,phase_after=start+40)
            for name,size in (("before_state",STATE_BYTES),("after_state",STATE_BYTES),
                              ("before_tables",6*PAGE),("after_tables",6*PAGE),
                              ("before_guards",48),("after_guards",48)):
                offsets[name]=r.at;row[name]=r.take(size)
            row["offsets"]=offsets;steps.append(row);order.append(("step",index))
        elif magic==b"HKPAGE01":
            step,virtual,physical,size,kind=r.words(5)
            require(steps and step==steps[-1]["index"] and size==PAGE,"page ordering/extent")
            require(kind<=5 and VA<=virtual<VA+64*PAGE and virtual%PAGE==0,"page descriptor")
            require(0xc01000<=physical<0x4000000 and physical%PAGE==0,"physical page extent")
            row=dict(step=step,virtual_address=virtual,physical_address=physical,bytes=size,
                kind=kind,data=r.take(size),offsets=dict(record=start,step=start+8,virtual_address=start+16,
                physical_address=start+24,bytes=start+32,kind=start+40,data=start+48))
            pages.append(row);order.append(("page",step,(virtual-VA)//PAGE,kind))
        else:
            require(magic==b"HKDONE01","unknown record marker")
            failure,=r.words(1);require(r.at==len(raw),"trailing guest output")
            return dict(cold_request=request,low=low,extra=extra,steps=steps,pages=pages,
                failure_stage=failure,order=order,footer_offset=start,trace_bytes=len(raw))


def geometry_values(geometry):
    values=geometry.get("symbols",geometry)
    g={name:(row["value"] if isinstance(row,dict) else row) for name,row in values.items()}
    needed=("__kernel_start","__kernel_end","state","anon_context","pmm_work","user_memory_work",
            "pmm_metadata","counters","state_guard_after","phase_guard_after",
            "anon_pt_a","anon_pt_b","phase","stack","stack_top",*TABLE_NAMES)
    require(all(name in g and type(g[name]) is int and 0<=g[name]<=U64 for name in needed),"complete final ELF geometry")
    require(g["__kernel_start"]==0x100000 and 0x100000<g["__kernel_end"]<=0x400000
            and g["__kernel_end"]%PAGE==0,"final kernel geometry")
    for name,offset in (("anon_context",CONTEXT_AT),("pmm_work",POOL_AT),("user_memory_work",CLAIM_AT),
                        ("pmm_metadata",METADATA_AT),("counters",COUNTERS_AT),("state_guard_after",STATE_BYTES)):
        require(g[name]==g["state"]+offset,("state alias",name))
    require(g["phase_guard_after"]==g["phase"]+8,"phase extent")
    for index,name in enumerate(TABLE_NAMES):require(g[name]==g["pml4"]+index*PAGE,("table alias",name))
    require(g["anon_pt_a"]==g["anon_context"]+32768 and g["anon_pt_b"]==g["anon_context"]+36864,"anonymous table aliases")
    require(g["state"]%PAGE==0 and g["pml4"]%PAGE==0 and g["stack_top"]%16==0
            and g["stack_top"]-g["stack"]==262144,"state/table/stack alignment")
    ranges=[(g["pml4"],6*PAGE),(g["state"],STATE_BYTES),(g["phase"],8),(g["stack"],g["stack_top"]-g["stack"])]
    ordered=sorted((base,base+size) for base,size in ranges)
    require(all(g["__kernel_start"]<=a<b<=g["__kernel_end"] for a,b in ordered)
            and all(a[1]<=b[0] for a,b in zip(ordered,ordered[1:])),"disjoint loaded mutable roots")
    return g


def initial_state(request):
    memory=bytearray([0xa5])*61504
    memory[:PAGE]=bytes(PAGE);memory[36864:49152]=bytes(12288);memory[49216:]=bytes(12288)
    return request+bytes(16384-32)+memory+words(0,0x1234,0,0x5678)


def config(g):
    return words(anon_model.HEADER_MAGIC,1,g["__kernel_start"],g["__kernel_end"],
        g["pml4"],g["pdpt"],g["kernel_pd"],g["user_pd"],g["anon_context"],CONTEXT_BYTES,
        g["anon_pt_a"],g["anon_pt_b"],VA,64,0xc01000,0x4000000,
        g["pmm_work"],12288,g["user_memory_work"],12288,4096,544,4096,*([0]*9))


def cold_expected(parsed,step):
    before,after=step["before_state"],step["after_state"]
    old_boot=before[:16384]
    status,receipt,canonical=boot_model.reference(parsed["low"],parsed["extra"],old_boot)
    same(after[:32],old_boot[:32],"cold immutable request")
    if status:
        same(after[32:160],old_boot[32:160],"refused cold receipt")
        same(after[16384:],before[16384:],"cold refusal memory/counters")
        return dict(status=status,claimed_pages=[])
    same(after[32:160],receipt,"cold receipt from physical input")
    same(after[3800:3800+len(canonical)],canonical,"canonical firmware rows")
    fields=struct.unpack("<16Q",receipt)
    require(fields[3]==0,"module-free guest contract")
    logical_boot=memory_model.pmm_reference.boot_fixture(list(struct.iter_unpack("<QQII",canonical)),(),
        kernel_start=fields[8],kernel_end=fields[9],info=fields[4],map_address=fields[5],map_bytes=fields[6],flags=fields[7])
    require(memory_model.pmm_reference.decode_boot(after[:16384])==
            memory_model.pmm_reference.decode_boot(logical_boot),"retained cold mirrors")
    prediction=memory_model.predict([logical_boot,before[16384:COUNTERS_AT],before[COUNTERS_AT:]],memory_model.SHAPES)
    require(prediction["unconstrained_memory_ranges"]==[],"complete memory-start model required")
    expected=bytearray(prediction["after"][1])
    if prediction["pmm_status"]==0:
        at=memory_model.PMM_AT
        expected[at+8512:at+8536]=expected[at+4384:at+4408]
    if prediction["claim_status"]==0:
        at=memory_model.CLAIM_AT
        expected[at+8768:at+8792]=expected[at+288:at+312]
        # Six allocations precede the final count query, which preserves this packet.
        expected[at+8800:at+8832]=words(0,1,1,0)
    same(after[16384:COUNTERS_AT],expected,"complete cold memory-start state")
    same(after[COUNTERS_AT:],prediction["after"][2],"cold call counters")
    return dict(status=prediction["status"],claimed_pages=prediction["physical_pages"])


def anonymous_expected(before,entry):
    prediction=anon_model.model(before[POOL_AT:POOL_AT+12288],before[CLAIM_AT:CLAIM_AT+12288],
                               before[CONTEXT_AT:CONTEXT_AT+CONTEXT_BYTES],entry)
    context=bytearray(prediction["context"])
    for event in prediction["predicted_provider_sequence"]:
        if event["provider"]!="pmm":continue
        context[768:792]=words(*event["reply"])
        if event["operation"]==0:context[800:832]=words(0,1,event["argument"],0)
        elif event["operation"]==1:context[800:832]=words(1,event["argument"],1,0)
        else:require(event["operation"]==2,"known allocator operation")
    expected=bytearray(before);expected[CONTEXT_AT:CONTEXT_AT+CONTEXT_BYTES]=context
    return prediction,bytes(expected)


def root_tables(g,dynamic):
    raw=bytearray(6*PAGE)
    for at,value in ((0,g["pdpt"]|7),(2048,g["pdpt"]|3),(PAGE,g["kernel_pd"]|7),
                     (PAGE+8,g["user_pd"]|7),(4*PAGE,g["user_pt"]|7),(4*PAGE+8,dynamic)):
        struct.pack_into("<Q",raw,at,value)
    for index in range(512):struct.pack_into("<Q",raw,2*PAGE+index*8,index*0x200000|0x83)
    return bytes(raw)


def table_compare(actual,expected,label):
    require(len(actual)==len(expected)==6*PAGE,(label,"table shape"))
    for index,(seen,wanted) in enumerate(zip(struct.unpack("<3072Q",actual),struct.unpack("<3072Q",expected))):
        mask=(0x60 if 1024<=index<1536 else 0x20) if wanted&1 else 0
        require(seen&~mask==wanted,(label,"page-table entry",index,seen,wanted,mask))


def table_continuity(before,after,before_expected,after_expected,label):
    for index,(old,new,wanted_old,wanted_new) in enumerate(zip(struct.unpack("<3072Q",before),
            struct.unpack("<3072Q",after),struct.unpack("<3072Q",before_expected),struct.unpack("<3072Q",after_expected))):
        if wanted_old==wanted_new:require(old&0x60&~new==0,(label,"hardware A/D decreased",index))


def dynamic_table(g,state,active):
    if not active:return 0
    selection=get(state,CONTEXT_AT+280)
    require(selection in (0,1),"active shadow-table index")
    return g["anon_pt_a" if selection==0 else "anon_pt_b"]|7


def continuity(previous,current,index,g):
    expected=bytearray(previous["after_state"])
    if index==2:expected[CONTEXT_AT:CONTEXT_AT+256]=config(g)
    if index>=4:expected[CONTEXT_AT+384:CONTEXT_AT+448]=words(*REQUESTS[index-4])
    # Only actual page observations may add A/D bits in the active leaf table.
    inventory=PAGE_INVENTORY.get(previous["index"])
    if inventory is not None:
        selection=get(previous["after_state"],CONTEXT_AT+280)
        for slot in inventory[0]:
            at=CONTEXT_AT+32768+selection*PAGE+slot*8
            old,new=get(expected,at),get(current["before_state"],at)
            require(old&1 and new&~0x60==old&~0x60 and old&0x60&~new==0,
                    ("observed active-leaf A/D continuity",index,slot))
            allowed=0x60 if 2 in inventory[1] else 0x20
            require((old^new)&~allowed==0,("unobserved leaf write",index,slot))
            struct.pack_into("<Q",expected,at,new)
    same(current["before_state"],expected,("complete state continuity",index))


def validate_pages(parsed,low_memory):
    expected=[]
    for index in range(2 if low_memory else 10):
        expected.append(("step",index))
        if index in PAGE_INVENTORY and not low_memory:
            slots,kinds=PAGE_INVENTORY[index]
            expected.extend(("page",index,slot,kind) for slot in slots for kind in kinds)
    require(parsed["order"]==expected,"complete ordered step/page inventory")
    patterns={};physical_pages=set()
    for page in parsed["pages"]:
        index,kind=page["step"],page["kind"];slot=(page["virtual_address"]-VA)//PAGE
        state=parsed["steps"][index]["after_state"]
        decoded=page_model.decode_book(state[CONTEXT_AT+8192:CONTEXT_AT+8736])
        require(decoded is not None,"observed ownership book")
        physical=decoded[1][slot]
        require(page["physical_address"]==physical and physical!=0,"observed physical owner")
        physical_pages.add(physical)
        if kind in (0,1):wanted=bytes(PAGE)
        elif kind in (2,3):
            wanted=words(0x3141592653580000|(index<<8)|slot)*512;patterns[slot]=(physical,wanted)
        else:
            require(slot in patterns and patterns[slot][0]==physical,"retained physical lifetime")
            wanted=patterns[slot][1]
        same(page["data"],wanted,("complete physical/virtual page",index,slot,kind))
    return dict(page_records=len(parsed["pages"]),full_page_bytes=len(parsed["pages"])*PAGE,
                distinct_observed_physical_pages=len(physical_pages))


def validate_trace(parsed,geometry,low_memory=False):
    with no_execution():
        g=geometry_values(geometry)
        require(type(low_memory) is bool,"explicit low-memory scope")
        require(parsed["failure_stage"]==U64,"guest success footer")
        require(len(parsed["steps"])==(2 if low_memory else 10),"complete guest lifecycle")
        request=parsed["cold_request"]
        require((get(request,0),get(request,16),get(request,24))==
                (0x2badb002,g["__kernel_start"],g["__kernel_end"]),"cold request/final ELF binding")
        same(parsed["steps"][0]["before_state"],initial_state(request),"initial state")
        previous=previous_tables=previous_expected=cold=None
        statuses=[];provider_calls=0
        for index,step in enumerate(parsed["steps"]):
            require(step["index"]==step["kind"]==index,"semantic step ordering")
            for name in ("before_guards","after_guards"):
                same(step[name],words(*([GUARD]*6)),("all state/phase/stack guards",index,name))
            if previous is not None:continuity(previous,step,index,g)
            before,after=step["before_state"],step["after_state"]
            phase_before=0 if index<=1 else 1
            phase_after=0 if index==0 or low_memory else 1
            require((step["phase_before"],step["phase_after"])==(phase_before,phase_after),("phase transition",index))
            if index==0:
                cold=cold_expected(parsed,step);status=cold["status"]
                require(status==((-12)&U64 if low_memory else 0),"cold status for RAM case")
            elif index==1:
                status=cold["status"];expected=bytearray(before)
                if not low_memory:
                    same(before[COUNTERS_AT:],words(1,0,1,0),"handoff complete cold receipt")
                    expected[12288:16384]=bytes(4096);expected[20480:53248]=bytes(32768)
                same(after,expected,"complete phase handoff")
            elif index==3:
                status=(-16)&U64;same(after,before,"repeat handoff preserves both live roots")
            else:
                prediction,expected=anonymous_expected(before,"init" if index==2 else "syscall")
                status=prediction["status"];same(after,expected,("complete independent anonymous state",index))
                provider_calls+=len(prediction["predicted_provider_sequence"])
                ownership=ownership_model.model(after[POOL_AT:POOL_AT+12288],after[CLAIM_AT:CLAIM_AT+12288],
                                                after[METADATA_AT:METADATA_AT+4640])
                require(ownership["status"]==0,("anonymous physical ownership",index))
            require(step["status"]==status,("full-width native status",index,step["status"],status))
            before_expected=root_tables(g,dynamic_table(g,before,index>=3))
            after_expected=root_tables(g,dynamic_table(g,after,index>=2))
            table_compare(step["before_tables"],before_expected,(index,"before"))
            table_compare(step["after_tables"],after_expected,(index,"after"))
            table_continuity(step["before_tables"],step["after_tables"],before_expected,after_expected,(index,"call"))
            if previous is not None:
                table_continuity(previous_tables,step["before_tables"],previous_expected,before_expected,(index,"observer"))
            previous,previous_tables,previous_expected=step,step["after_tables"],after_expected
            statuses.append(status)
        page_result=validate_pages(parsed,low_memory)
        if not low_memory:
            first=page_model.decode_book(parsed["steps"][4]["after_state"][CONTEXT_AT+8192:CONTEXT_AT+8736])[1]
            reused=page_model.decode_book(parsed["steps"][8]["after_state"][CONTEXT_AT+8192:CONTEXT_AT+8736])[1]
            final=page_model.decode_book(parsed["steps"][9]["after_state"][CONTEXT_AT+8192:CONTEXT_AT+8736])[1]
            require(reused[:3]==first[:3] and not any(final),"middle frame reuse and final anonymous retirement")
            require(set(pa for pa in first if pa).isdisjoint(cold["claimed_pages"]),"original six claims preserved")
        entries=dict(cold_start=sum(s["kind"]==0 for s in parsed["steps"]),
            handoff=sum(s["kind"] in (1,3) for s in parsed["steps"]),
            anonymous_init=sum(s["kind"]==2 for s in parsed["steps"]),
            anonymous_syscall=sum(4<=s["kind"]<=9 for s in parsed["steps"]))
        require(sum(entries.values())==len(statuses),"complete native entry accounting")
        return dict(schema=SCHEMA,status="PASS",low_memory=low_memory,step_records=len(statuses),entry_records=entries,
            statuses=statuses,initial_claimed_pages=cold["claimed_pages"],predicted_provider_events=provider_calls,
            **page_result,state_transition_bytes=len(statuses)*STATE_BYTES,
            complete_root_table_snapshot_bytes=len(statuses)*2*6*PAGE,
            cold_boot_private_scratch_semantically_verified=False,entire_anonymous_context_compared=True,
            compiler_invocations=0,subject_calls=0,privileged_calls=0,guest_executions=0,
            cpl3_syscall_instruction_qualified=False,default_runtime_installed=False,full_linux_acceptance="HOLD")


def refusal_controls(raw,geometry,low_memory=False):
    """Reject changed semantic observations, not merely changed file hashes."""
    parsed=decode_trace(raw);validate_trace(parsed,geometry,low_memory)
    steps=parsed["steps"];cases=[("truncated",raw[:-1]),("trailing",raw+b"x")]
    def byte(label,offset,mask=1):
        changed=bytearray(raw);changed[offset]^=mask;cases.append((label,bytes(changed)))
    byte("header",0)
    byte("cold-status-high-word",steps[0]["offsets"]["status"]+7)
    byte("phase-before",steps[1]["offsets"]["phase_before"])
    byte("phase-after-high-word",steps[1]["offsets"]["phase_after"]+7)
    byte("initial-counters",steps[0]["offsets"]["before_state"]+COUNTERS_AT)
    byte("handoff-allocator",steps[1]["offsets"]["after_state"]+METADATA_AT)
    byte("guard",steps[0]["offsets"]["after_guards"]+40)
    byte("absent-root-pte",steps[0]["offsets"]["after_tables"]+5*PAGE)
    byte("footer-failure",parsed["footer_offset"]+8)
    if not low_memory:
        byte("config-root",steps[2]["offsets"]["before_state"]+CONTEXT_AT+32)
        byte("repeat-handoff-state",steps[3]["offsets"]["after_state"]+CONTEXT_AT)
        byte("mapped-metadata",steps[4]["offsets"]["after_state"]+METADATA_AT)
        byte("mapped-reply",steps[4]["offsets"]["after_state"]+CONTEXT_AT+448)
        byte("bitmap-private-reply",steps[4]["offsets"]["after_state"]+CONTEXT_AT+768)
        byte("bitmap-private-request",steps[4]["offsets"]["after_state"]+CONTEXT_AT+800)
        byte("next-request",steps[5]["offsets"]["before_state"]+CONTEXT_AT+384+16)
        byte("active-root-pte",steps[4]["offsets"]["after_tables"]+4*PAGE+8)
        active=get(steps[4]["after_state"],CONTEXT_AT+280)
        byte("active-leaf-address",steps[4]["offsets"]["after_state"]+CONTEXT_AT+32768+active*PAGE+1)
        byte("absent-leaf-ad",steps[4]["offsets"]["after_state"]+CONTEXT_AT+32768+active*PAGE+63*8,0x20)
        byte("page-physical-owner",parsed["pages"][0]["offsets"]["physical_address"]+1)
        byte("zero-page-content",parsed["pages"][0]["offsets"]["data"]+PAGE-1)
        retained=next(page for page in parsed["pages"] if page["kind"]==4)
        byte("retained-page-content",retained["offsets"]["data"]+217)
        reused=next(page for page in parsed["pages"] if page["step"]==8 and page["kind"]==0)
        byte("reused-page-not-zero",reused["offsets"]["data"]+131)
        start=parsed["pages"][0]["offsets"]["record"]
        cases.append(("missing-page",raw[:start]+raw[start+48+PAGE:]))
    refused=[]
    with no_execution():
        for label,changed in cases:
            try:validate_trace(decode_trace(changed),geometry,low_memory)
            except AssertionError as error:refused.append(dict(name=label,reason=str(error)))
            else:raise AssertionError(("changed semantic trace accepted",label))
    return dict(status="PASS",refused=len(refused),controls=refused,compiler_invocations=0,
                subject_calls=0,privileged_calls=0,guest_executions=0)


def strict_json(raw):
    def unique(pairs):
        value={}
        for key,item in pairs:
            require(key not in value,("duplicate JSON key",key));value[key]=item
        return value
    def invalid(value):raise AssertionError(("nonfinite JSON number",value))
    return json.loads(raw,object_pairs_hook=unique,parse_constant=invalid)


def fingerprint(raw):return dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())


def identity_bytes(raw,row,label):
    require(type(row.get("bytes")) is int and row["bytes"]>=0,(label,"byte count"))
    require(fingerprint(raw)=={key:row.get(key) for key in ("bytes","sha256")},(label,"identity"))
    return raw


def relative_name(name):
    require(isinstance(name,str) and name and "\\" not in name,("relative filename",name))
    path=PurePosixPath(name)
    require(not path.is_absolute() and path.as_posix()==name and ".." not in path.parts,("safe relative path",name))
    return path


def local_file(root,name):
    path=root.joinpath(*relative_name(name).parts)
    require(path.is_file() and not path.is_symlink() and path.resolve().is_relative_to(root.resolve()),
            ("retained regular file",str(path)))
    return path


def native_text_bindings(final,objects,read_artifact):
    text=final["sections"][".text"];bindings=[];ranges=[]
    for row in objects:
        original=object_elf(read_artifact(row));section=original["sections"][".text"]
        exports={name:s for name,s in original["symbols"].items()
                 if s["info"]==18 and s["section"]==section["index"]}
        require(exports,("native exports",row["role"]))
        bases={final["symbols"][name]["value"]-symbol["value"] for name,symbol in exports.items()}
        require(len(bases)==1,("native placement",row["role"]))
        base=bases.pop();wanted=bytearray(section["data"]);changes=[];fields=set()
        for offset,info,addend in struct.iter_unpack("<QQq",original["sections"].get(".rela.text",{"data":b""})["data"]):
            require(1<=offset<=len(wanted)-4 and offset not in fields,"bounded unique relocation")
            fields.add(offset);target=original["records"][info>>32]["name"]
            require(info&0xffffffff==4 and addend==-4 and wanted[offset-1]==0xe8 and
                    wanted[offset:offset+4]==bytes(4),"declared rel32 call only")
            displacement=final["symbols"][target]["value"]+addend-base-offset
            require(-(1<<31)<=displacement<(1<<31),"rel32 destination")
            struct.pack_into("<i",wanted,offset,displacement)
            changes.append(dict(offset=offset,target=target,displacement=displacement))
        at=base-text["address"]
        require(0<=at and at+len(wanted)<=len(text["data"]),"native text extent")
        same(text["data"][at:at+len(wanted)],wanted,("complete loaded native bytes",row["role"]))
        ranges.append((base,base+len(wanted)))
        bindings.append(dict(role=row["role"],object={k:row[k] for k in ("path","bytes","sha256")},
            base=base,text_bytes=len(wanted),text_sha256=hashlib.sha256(wanted).hexdigest(),
            exports={name:final["symbols"][name]["value"] for name in exports},relocations=changes))
    ranges.sort();require(all(a[1]<=b[0] for a,b in zip(ranges,ranges[1:])),"disjoint native objects")
    return bindings


def frozen_build(path):
    """Verify the original captured snapshot, never substitute current checkout bytes."""
    path=Path(path);root=path.parent;raw=path.read_bytes();report=strict_json(raw)
    require(report["schema"]=="heptakernel.disk-init-bitmap-anon-guest.v1" and report["status"]=="BUILT","captured build")
    require(type(report["guest_executions"]) is int and report["guest_executions"]==0,"build execution scope")
    for field in ("default_runtime_installed","privileged_host_execution","provider_doubles","unified_mixed_profile_native_gate"):
        require(report[field] is False,("captured build scope",field))
    require(report["full_linux_acceptance"]=="HOLD","captured Linux scope")
    recorded=PurePosixPath(report["output"]);require(recorded.is_absolute(),"recorded build directory")
    def artifact(row):
        origin=PurePosixPath(row["path"])
        require(origin.is_relative_to(recorded),"artifact original directory")
        name=origin.relative_to(recorded).as_posix();relative_name(name)
        require(report["artifacts"][name]=={k:row[k] for k in ("path","bytes","sha256")},"artifact recorded identity")
        return identity_bytes(local_file(root,name).read_bytes(),row,name)
    for name,row in report["artifacts"].items():
        require(row["path"]==str(recorded/relative_name(name)),("original artifact path",name));artifact(row)
    actual={p.relative_to(root).as_posix() for p in root.rglob("*") if p.is_file() and p!=path}
    require(actual==set(report["artifacts"]),"exact captured artifact inventory")
    source_roots=set()
    for name,row in report["source_inputs"].items():
        relative_name(name);origin=PurePosixPath(row["path"])
        require(origin.is_absolute() and str(origin).endswith("/"+name),("original source path",name))
        source_roots.add(str(origin)[:-len(name)-1])
        identity_bytes(local_file(root,"inputs/"+name).read_bytes(),row,("captured source",name))
    require(len(source_roots)==1,"single captured source root")
    captured_catalog=strict_json(local_file(root,"inputs/tests/disk_init_bitmap_anon_guest_v1_sources.json").read_bytes())
    require(captured_catalog==sorted(report["source_inputs"]),"captured source catalog")
    actual_sources={p.relative_to(root/"inputs").as_posix() for p in (root/"inputs").rglob("*") if p.is_file()}
    require(actual_sources==set(report["source_inputs"]),"exact captured source inventory")
    left_raw,right_raw=artifact(report["image"]["linked"]),artifact(report["image"]["image"])
    left,right=image_elf(left_raw),image_elf(right_raw)
    require((left["bits"],right["bits"],left["kind"],right["kind"])==(64,32,2,2),"linked guest ELF classes")
    allocated=lambda parsed:{name:(s["address"],s["size"],s["type"],s["flags"],s["data"])
        for name,s in parsed["sections"].items() if s["flags"]&2 or name.startswith(".hia.")}
    require(allocated(left)==allocated(right),"converted ELF loaded section equality")
    symbols={name:s["value"] for name,s in left["symbols"].items()}
    require(symbols==report["image"]["proof"]["symbols"],"geometry from actual ELF symbols")
    g=geometry_values(symbols)
    for parsed,elf_raw in ((left,left_raw),(right,right_raw)):
        require(parsed["entry"]==parsed["symbols"]["_start"]["value"],"actual guest entry")
        require(all(parsed["symbols"][name]["value"]==value for name,value in symbols.items()),"converted guest symbols")
        loads=sorted((s for s in parsed["segments"] if s["type"]==1),key=lambda s:s["address"])
        require(loads and all(s["address"]==s["physical"] and g["__kernel_start"]<=s["address"]<
                s["address"]+s["memory_bytes"]<=g["__kernel_end"] and s["flags"] in (5,6) for s in loads),"actual load geometry")
        require(all(a["address"]+a["memory_bytes"]<=b["address"] for a,b in zip(loads,loads[1:])),"disjoint load segments")
        for name,section in parsed["sections"].items():
            if not section["flags"]&2 or not section["size"]:continue
            begin,end=section["address"],section["address"]+section["size"]
            owners=[s for s in loads if s["address"]<=begin and end<=s["address"]+s["memory_bytes"]]
            require(len(owners)==1,("loaded section owner",name));segment=owners[0]
            require(bool(section["flags"]&1)==bool(segment["flags"]&2) and
                    (not section["flags"]&4 or segment["flags"]&1),"actual section permissions")
            if section["type"]!=8:
                offset=segment["offset"]+begin-segment["address"]
                require(offset+section["size"]<=segment["offset"]+segment["file_bytes"],"actual section file extent")
                same(elf_raw[offset:offset+section["size"]],section["data"],("actual load bytes",name))
    roles={"cold/"+n for n in ("compact","new-boot","new-claim","discover","adapter","leaf","boot","mmap","e820","reservation","owner")}
    roles|={"anonymous/"+n for n in ("map","shadow","ownership","coordinator","publish","zero")};roles.add("handoff")
    require(len(report["objects"])==18 and {row["role"] for row in report["objects"]}==roles,"complete native graph")
    bindings=native_text_bindings(left,report["objects"],artifact)
    require(bindings==report["image"]["proof"]["native"]==native_text_bindings(right,report["objects"],artifact),"captured complete native bindings")
    proof=report["image"]["proof"]
    require(proof["native_object_count"]==18 and proof["physical_stack_bytes"]==262144 and
            proof["final_guest_stack_qualified"] is True and proof["cpl3_syscall_instruction_qualified"] is False,"captured image scope")
    return report,g,dict(build_report=dict(path=str(path.resolve()),**fingerprint(raw)),
        recorded_build_output=report["output"],source_files=len(report["source_inputs"]),artifact_files=len(report["artifacts"]),
        source_snapshot_verified=True,current_checkout_substituted=False,final_elf_geometry_verified=True,
        all_native_text_bytes_rebound=True,native_objects=18,stack_proof_recomputed=False,
        image=report["image"]["image"],linked=report["image"]["linked"])


def execution_inputs(path,build,build_identity):
    path=Path(path);root=path.parent;raw=path.read_bytes();report=strict_json(raw)
    require(report["schema"]=="heptakernel.disk-init-bitmap-anon-guest-execution.v1" and report["status"]=="EXECUTED","execution receipt")
    require(report["build_report_sha256"]==build_identity["build_report"]["sha256"],"exact original build receipt")
    require({k:report["image"][k] for k in ("bytes","sha256")}==
            {k:build["image"]["image"][k] for k in ("bytes","sha256")},"actual executed image identity")
    require(report["guest_mode"]=="single BSP CPL0 native entry calls" and
            type(report["actual_cpl3_syscall_instructions"]) is int and report["actual_cpl3_syscall_instructions"]==0,"execution entry scope")
    require(report["complete_semantic_replay_required"] is True and report["semantic_qualification"] is False and
            report["default_runtime_installed"] is False and report["full_linux_acceptance"]=="HOLD","execution qualification scope")
    recorded=PurePosixPath(report["output"])
    require(recorded.is_absolute() and str(recorded)==report["output"],"original execution directory")
    def locate(row,name):
        require(type(row["path"]) is str and row["path"]==str(recorded/name) and
                PurePosixPath(row["path"]).parent==recorded,("same-named original output artifact",name))
        return identity_bytes(local_file(root,name).read_bytes(),row,name)
    runner=identity_bytes(local_file(root,"runner-source.py").read_bytes(),report["runner"],"original runner snapshot")
    for owner in ("runner","image","qemu"):
        require(PurePosixPath(report[owner]["path"]).is_absolute() and
                type(report[owner]["bytes"]) is int and report[owner]["bytes"]>0,"machine input identity")
    version=report["qemu_version"]
    require(version["argv"]==[report["qemu"]["path"],"--version"] and version["returncode"]==0,"QEMU version receipt")
    version_stdout=locate(version["stdout"],"qemu-version.stdout")
    require(version_stdout.startswith(b"QEMU emulator version ") and locate(version["stderr"],"qemu-version.stderr")==b"","QEMU version observation")
    runs=report["runs"]
    require(type(report["guest_boots"]) is int and 1<=len(runs)==report["guest_boots"]<=8,"recorded boot count")
    require(report["matrix"]==[[r["board"],r["memory_mib"]] for r in runs],"recorded matrix order")
    seen=set();observations=[]
    for row in runs:
        board,memory=row["board"],row["memory_mib"]
        require(type(board) is str and type(memory) is int and (board,memory) in MATRIX and (board,memory) not in seen,"unique declared matrix case")
        seen.add((board,memory));label=f"{board}-{memory}"
        require(row["label"]==label and type(row["returncode"]) is int and row["returncode"]==33,"successful guest machine exit")
        elapsed=row["elapsed_seconds"]
        require(type(elapsed) in (int,float) and math.isfinite(elapsed) and elapsed>=0,"execution elapsed observation")
        require(strict_json(local_file(root,label+".result.json").read_bytes())==row,"unmodified per-case result receipt")
        command=strict_json(local_file(root,label+".command.json").read_bytes())
        require(command==row["command"] and command["image"]==report["image"] and command["qemu"]==report["qemu"],"per-case machine identity")
        argv=[report["qemu"]["path"],"-machine",board,"-accel","tcg","-cpu","qemu64","-smp","1","-m",str(memory),
            "-nodefaults","-display","none","-serial","none","-monitor","none","-no-reboot","-kernel",report["image"]["path"],
            "-debugcon","stdio","-global","isa-debugcon.iobase=0xe9","-device","isa-debug-exit,iobase=0xf4,iosize=0x04"]
        require(command["argv"]==argv and type(command["timeout_seconds"]) is int and command["timeout_seconds"]>0,"exact guest invocation")
        require(locate(row["stderr"],label+".stderr")==b"","no guest stderr")
        stdout=row["stdout"]
        require(stdout["path"]==str(recorded/(label+".stdout")) and type(stdout["bytes"]) is int and
                0<stdout["bytes"]<=16*1024*1024,"bounded original trace identity")
        compressed=locate(row["compressed_stdout"],label+".stdout.gz")
        require(len(compressed)<=16*1024*1024,"bounded compressed observation")
        with gzip.GzipFile(fileobj=io.BytesIO(compressed)) as stream:decoded=stream.read(stdout["bytes"]+1)
        identity_bytes(decoded,stdout,"decompressed original trace")
        if (root/(label+".stdout")).exists():same(locate(stdout,label+".stdout"),decoded,"raw and compressed observation")
        observations.append((row,decoded))
    identity=dict(path=str(path.resolve()),**fingerprint(raw),recorded_output=report["output"],matrix=report["matrix"],
        runner_source_snapshot=dict(path=str((root/"runner-source.py").resolve()),**fingerprint(runner)),
        original_paths_preserved=True,compressed_and_original_trace_identities_verified=True)
    return report,observations,identity


def replay_executions(build_report,executions,controls=False):
    """Data-only replay of exactly eight retained cases, with no duplicate merging."""
    with no_execution():
        require(executions,"at least one original execution report")
        build,g,build_identity=frozen_build(build_report)
        evidence=[execution_inputs(path,build,build_identity) for path in executions]
        cases=[(row["board"],row["memory_mib"]) for _,rows,_ in evidence for row,_ in rows]
        require(len(cases)==8 and len(set(cases))==8 and set(cases)==MATRIX,"exact pc/q35 x 8/16/32/64 matrix without duplicates")
        require(len({receipt["output"] for receipt,_,_ in evidence})==len(evidence),"distinct original execution directories")
        machine={k:evidence[0][0][k] for k in ("image","qemu","runner")}
        require(all({k:r[k] for k in machine}==machine for r,_,_ in evidence),"one exact machine input identity across reports")
        results=[]
        for report,rows,identity in evidence:
            for row,raw in rows:
                low_memory=row["memory_mib"]==8
                result=validate_trace(decode_trace(raw),g,low_memory)
                result.update(label=row["label"],board=row["board"],memory_mib=row["memory_mib"],
                    original_trace=row["stdout"],original_execution_report_sha256=identity["sha256"],
                    machine_returncode=row["returncode"],machine_elapsed_seconds=row["elapsed_seconds"])
                if controls:result["refusal_controls"]=refusal_controls(raw,g,low_memory)
                results.append(result)
        results.sort(key=lambda r:(r["board"],r["memory_mib"]))
        entries={name:sum(result["entry_records"][name] for result in results) for name in results[0]["entry_records"]}
        replay_sources={str(Path(module.__file__).resolve().relative_to(ROOT)):
            dict(path=str(Path(module.__file__).resolve()),**fingerprint(Path(module.__file__).resolve().read_bytes()))
            for module in tuple(sys.modules.values()) if getattr(module,"__file__",None) and
            Path(module.__file__).suffix==".py" and Path(module.__file__).resolve().is_relative_to(ROOT)}
        return dict(schema=SCHEMA+".matrix",status="PASS",build=build_identity,machine_inputs=machine,
            replay_source_inputs=replay_sources,replay_source_inventory="loaded repository Python modules in this replay process",
            executions=[identity for _,_,identity in evidence],matrix=[[r["board"],r["memory_mib"]] for r in results],
            qualified_guest_boots=8,complete_lifecycle_cases=6,low_memory_refusal_cases=2,
            qualified_native_entry_records=sum(r["step_records"] for r in results),
            qualified_entry_records=entries,qualified_anon_syscall_entries=entries["anonymous_syscall"],
            observed_full_page_records=sum(r["page_records"] for r in results),
            observed_full_page_bytes=sum(r["full_page_bytes"] for r in results),
            predicted_provider_events=sum(r["predicted_provider_events"] for r in results),
            semantic_refusal_controls=sum(r.get("refusal_controls",{}).get("refused",0) for r in results),
            results=results,compiler_invocations=0,subject_calls=0,privileged_calls=0,guest_executions=0,
            retained_execution_credit_only=True,cold_boot_private_scratch_semantically_verified=False,
            cpl3_syscall_instruction_qualified=False,default_runtime_installed=False,full_linux_acceptance="HOLD")


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--trace",type=Path,help="one observation, without execution receipt qualification")
    parser.add_argument("--geometry",type=Path,help="symbol mapping or guest build report for --trace")
    parser.add_argument("--build-report",type=Path,help="original captured report and complete frozen build directory")
    parser.add_argument("--execution",type=Path,action="append",help="original execution report; repeat for disjoint partial campaigns")
    parser.add_argument("--low-memory",action="store_true")
    parser.add_argument("--controls",action="store_true")
    parser.add_argument("--output",type=Path)
    args=parser.parse_args()
    if args.output:require(not args.output.exists(),"fresh replay output required")
    if args.build_report or args.execution:
        if not args.build_report or not args.execution or args.trace or args.geometry or args.low_memory:
            parser.error("--build-report and --execution are required together, without single-trace options")
        result=replay_executions(args.build_report,args.execution,args.controls)
    else:
        if not args.trace or not args.geometry:parser.error("use --build-report/--execution or --trace/--geometry")
        with no_execution():
            raw=args.trace.read_bytes();geometry=strict_json(args.geometry.read_bytes())
            if "image" in geometry:geometry=geometry["image"]["proof"]["symbols"]
            result=validate_trace(decode_trace(raw),geometry,args.low_memory)
            result["trace_sha256"]=hashlib.sha256(raw).hexdigest()
            if args.controls:result["refusal_controls"]=refusal_controls(raw,geometry,args.low_memory)
    if args.output:
        args.output.write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
    print(json.dumps(result,sort_keys=True))


if __name__=="__main__":main()
