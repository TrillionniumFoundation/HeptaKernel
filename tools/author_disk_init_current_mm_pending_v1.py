#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author a first-exec current-MM pending data constructor.

The original current-MM owner and full joint bound gate are real ordinary imports.
This module writes only candidate/staging comparison bytes, never live context,
PMM metadata, a lease receipt, a page frame, or hardware.
"""
from __future__ import annotations
import argparse,hashlib,json,re,sys
from pathlib import Path

if sys.flags.optimize or not __debug__:
    raise SystemExit("Pending current-MM authoring requires assertions")

ROOT=Path(__file__).resolve().parents[1]
SOURCE=ROOT/"src/disk_init_current_mm_pending_v1.hepta"
ABI=ROOT/"compatibility/disk-init-current-mm-pending-v1-abi.json"
EXPORT="native_disk_init_current_mm_pending_v1"
BOUND="native_disk_init_exec_joint_bound_context_v1"
OWNER="native_disk_init_current_mm_ownership_v1"
PROFILE="hepta.hia.program.disjoint.v1"
CONTEXT_BYTES=122880
WORK_BYTES=522800
CANDIDATE=65600
STAGING=73792
STATE_BYTES=8192
RECORD=6144
MM_MAGIC=int.from_bytes(b"HKXMM001","little")
OLD_CONFIG_MAGIC=int.from_bytes(b"HKVMC001","little")
MASK=(1<<64)-1
PINS={
    "src/disk_init_exec_joint_frames_v1.hepta":"eee53c1a9b5bb70fcc3e67628fe1c98135a6cf85366200c0017a1a9c835b69f5",
    "src/disk_init_exec_joint_bound_context_v1.hepta":"a67225b467593b0d04cc7521a5b6d34172944e7a47b22cf1334ec0f730fb3e1f",
    "src/disk_init_current_mm_ownership_v1.hepta":"04cd3191ffa2ac8c6e9bbe85c392faf7736ebef4d32df45ed87d5efd85c1e0fb",
    "compatibility/disk-init-exec-joint-bound-context-v1-abi.json":"0987e7d803482090a577062f56bd16d415df1923d34020ac4c892a7f8f9bf768",
    "compatibility/disk-init-exec-joint-path-reserve-v1-abi.json":"a7f14fcd73f31f3525588c09dc354e21c6d26b7af8cc225164e570f0573d21c0",
}
HELPERS={"xj_read":"cmp_read","xj_write":"cmp_write","xj_copy":"cmp_copy","xj_empty":"cmp_empty"}
sha=lambda data:hashlib.sha256(data).hexdigest()

def functions(source):
    rows=re.findall(rb"^fn ([A-Za-z0-9_]+)\([^\n]*\n.*?^end\n",source,re.M|re.S)
    blocks=re.findall(rb"^fn [A-Za-z0-9_]+\([^\n]*\n.*?^end\n",source,re.M|re.S)
    assert len(rows)==len(set(rows))==len(blocks)
    return {name.decode():block for name,block in zip(rows,blocks,strict=True)}

class Writer:
    def __init__(self):self.lines=[];self.serial=0
    def line(self,value):self.lines.append(value)
    def v(self,kind,operation):
        self.serial+=1;name="cmp_v"+str(self.serial)
        self.line("  "+name+":"+kind+" = "+operation);return name
    def c(self,value,kind="u64"):return self.v(kind,"const() "+json.dumps({"value":value},separators=(",",":")))
    def op(self,kind,name,*args):return self.v(kind,name+"("+",".join(args)+")")
    def call(self,kind,name,*args):return self.v(kind,"call("+",".join(args)+") "+json.dumps({"function":name},separators=(",",":")))
    def all(self,values):
        result=self.c(True,"bool")
        for value in values:result=self.op("bool","bool.and",result,value)
        return result
    def eq(self,left,right):
        return self.op("bool","compare.eq",left,self.c(right) if isinstance(right,int) else right)
    def read(self,root,at):return self.call("u64","cmp_read",root,self.c(at),self.c(8))
    def write(self,root,at,value):
        return self.call("u64","cmp_write",root,self.c(at),self.c(value) if isinstance(value,int) else value)
    def fill(self,root,at,count):
        offset=self.c(at,"usize");size=self.c(count,"usize");zero=self.c(0,"u8")
        self.line("  _ = buffer.fill_range("+",".join((root,offset,size,zero))+")")
    def borrow(self,kind,root,at,count):
        off=self.c(at,"usize");size=self.c(count,"usize")
        return self.v(kind,("borrow.read_range" if kind=="readbuf" else "borrow.mut_range")+"("+",".join((root,off,size))+")")
    def end(self,view):self.line("  _ = loan.end("+view+")")
    def copy(self,source,at,target,to,count):
        old=self.borrow("readbuf",source,at,count);new=self.borrow("mutbuf",target,to,count)
        self.call("u64","cmp_copy",old,new);self.end(new);self.end(old)
    def result(self):return ("\n".join(self.lines)+"\n").encode()

def entry(t):
    t.line("fn "+EXPORT+"(status0:u64,context0:readbuf,work0:mutbuf) -> (u64) effects(read,write,trap) entry(start)")
    t.line("block start(status0:u64,context0:readbuf,work0:mutbuf)")
    okay=t.all([t.op("bool","compare.eq",t.op("usize","buffer.len","context0"),t.c(CONTEXT_BYTES,"usize")),
                t.op("bool","compare.eq",t.op("usize","buffer.len","work0"),t.c(WORK_BYTES,"usize"))])
    t.line("  branch "+okay+" retire(status0,context0,work0) invalid()")
    t.line("block retire(status1:u64,context1:readbuf,work1:mutbuf)")
    t.fill("work1",CANDIDATE,STATE_BYTES*2)
    t.line("  branch "+t.eq("status1",0)+" gate(status1,context1,work1) forward(status1)")
    t.line("block gate(status2:u64,context2:readbuf,work2:mutbuf)")
    readonly=t.borrow("readbuf","work2",0,WORK_BYTES)
    result=t.call("u64",BOUND,"status2","context2",readonly);t.end(readonly)
    t.line("  branch "+t.eq(result,0)+" old_config(context2,work2) forward("+result+")")
    t.line("block old_config(context3:readbuf,work3:mutbuf)")
    okay=t.all([t.eq(t.read("context3",0),OLD_CONFIG_MAGIC),t.eq(t.read("context3",8),1)])
    t.line("  branch "+okay+" empty_record(context3,work3) invalid()")
    t.line("block empty_record(context4:readbuf,work4:mutbuf)")
    view=t.borrow("readbuf","context4",4096+RECORD,512)
    empty=t.call("bool","cmp_empty",view);t.end(view)
    t.line("  branch "+empty+" generation(context4,work4) busy()")
    t.line("block generation(context5:readbuf,work5:mutbuf)")
    gen=t.read("context5",8208)
    okay=t.all([t.op("bool","compare.ge",gen,t.c(1)),t.op("bool","compare.lt",gen,t.c(MASK-1))])
    t.line("  branch "+okay+" build(context5,work5) invalid()")
    t.line("block build(context6:readbuf,work6:mutbuf)")
    lease=t.borrow("readbuf","work6",0,20480)
    stage=t.borrow("mutbuf","work6",STAGING,STATE_BYTES)
    t.call("u64","cmp_make","context6",lease,stage)
    t.end(stage);t.end(lease)
    t.line("  jump validate(context6,work6)")
    t.line("block validate(context7:readbuf,work7:mutbuf)")
    pool=t.borrow("readbuf","context7",40960,12288)
    claim=t.borrow("readbuf","context7",53312,12288)
    stage=t.borrow("readbuf","work7",STAGING,STATE_BYTES)
    result=t.call("u64",OWNER,pool,claim,stage)
    t.end(stage);t.end(claim);t.end(pool)
    t.line("  branch "+t.eq(result,0)+" publish(work7) owner_failure("+result+",work7)")
    t.line("block publish(work8:mutbuf)")
    # Keep the candidate record magic zero while every other byte is copied.
    t.copy("work8",STAGING,"work8",CANDIDATE,RECORD)
    t.copy("work8",STAGING+RECORD+8,"work8",CANDIDATE+RECORD+8,STATE_BYTES-RECORD-8)
    t.fill("work8",STAGING,STATE_BYTES)
    t.write("work8",CANDIDATE+RECORD,MM_MAGIC)
    t.line("  ret("+t.c(0)+")")
    t.line("block owner_failure(owner_status:u64,failed_work:mutbuf)")
    t.fill("failed_work",CANDIDATE,STATE_BYTES*2)
    t.line("  ret(owner_status)")
    t.line("block forward(previous_status:u64)")
    t.line("  ret(previous_status)")
    t.line("block invalid()")
    t.line("  ret("+t.c(MASK-21)+")")
    t.line("block busy()")
    t.line("  ret("+t.c(MASK-15)+")")
    t.line("end")

def make(t):
    t.line("fn cmp_make(source_context:readbuf,source_lease:readbuf,target_state:mutbuf) -> (u64) effects(read,write,trap) entry(make_start)")
    t.line("block make_start(source_context:readbuf,source_lease:readbuf,target_state:mutbuf)")
    t.copy("source_context",4096,"target_state",0,STATE_BYTES)
    for at,value in ((8,1),(16,1),(24,4096),(32,8),(40,6),(48,2),(56,4)):
        t.write("target_state",RECORD+at,value)
    generation=t.op("u64","int.add.wrap",t.read("source_context",8208),t.c(1))
    t.write("target_state",RECORD+64,generation)
    for dest,at in ((72,32),(80,40),(88,48)):
        t.write("target_state",RECORD+dest,t.read("source_context",at))
    t.write("target_state",RECORD+96,t.read("source_lease",176))
    t.write("target_state",RECORD+104,t.read("source_lease",184))
    t.copy("source_lease",128,"target_state",RECORD+128,128)
    # All reserved record bytes were zero in the admitted old context.
    t.write("target_state",RECORD,MM_MAGIC)
    t.line("  ret("+t.c(0)+")")
    t.line("end")

def source_contract(raw):
    fs=functions(raw)
    assert set(fs)=={EXPORT,"cmp_make",*HELPERS.values()}
    imports={BOUND,OWNER}
    calls={x.decode() for x in re.findall(rb'"function":"([A-Za-z0-9_]+)"',raw)}
    assert calls<=set(fs)|imports
    assert imports<=calls
    assert not re.search(rb"x86\.|effects\([^)]*privilege|buffer\.alloc",raw)
    graphs={}
    for name,body in fs.items():
        blocks=re.findall(rb"^block ([A-Za-z0-9_]+)\(([^)]*)\)\n",body,re.M)
        labels={x.decode() for x,_ in blocks};assert len(labels)==len(blocks)
        params=[x.split(b":")[0] for _,params in blocks for x in params.split(b",") if x]
        assert len(params)==len(set(params)),name
        pieces=re.split(rb"^block ([A-Za-z0-9_]+)\([^)]*\)\n",body,flags=re.M)
        edges={}
        for i in range(1,len(pieces),2):
            label=pieces[i].decode();text=pieces[i+1]
            targets=[]
            for line in text.splitlines():
                if line.startswith(b"  jump "):targets += re.findall(rb"^  jump ([A-Za-z0-9_]+)\(",line)
                if line.startswith(b"  branch "):targets += re.findall(rb" ([A-Za-z0-9_]+)\(",line)
            edges[label]={x.decode() for x in targets}
            assert edges[label]<=labels,(name,edges[label]-labels)
        begin=re.search(rb"entry\(([A-Za-z0-9_]+)\)",body)[1].decode()
        found=set();pending=[begin]
        while pending:
            label=pending.pop()
            if label in found:continue
            found.add(label);pending.extend(edges[label]-found)
        assert found==labels,(name,labels-found)
        graphs[name]=dict(blocks=len(labels),all_reachable=True,unique_block_parameters=True)
    return graphs

def compose():
    for path,want in PINS.items():assert sha((ROOT/path).read_bytes())==want,path
    original=(ROOT/"src/disk_init_exec_joint_frames_v1.hepta").read_bytes()
    fs=functions(original);copied=[];inverse={}
    for old,new in HELPERS.items():
        body=fs[old];new_body=re.sub(rb"\b"+old.encode()+rb"\b",new.encode(),body)
        back=re.sub(rb"\b"+new.encode()+rb"\b",old.encode(),new_body)
        assert back==body
        copied.append(new_body)
        inverse[old]=dict(private_name=new,bytes=len(body),sha256=sha(body),complete_inverse_equal=True)
    t=Writer();entry(t);make(t)
    header=("hia-asm.v1 "+PROFILE+" selfhost_elf\nexports("+EXPORT+")\n"
       "import "+BOUND+"(u64,readbuf,readbuf) -> (u64) effects(read,trap)\n"
       "import "+OWNER+"(readbuf,readbuf,readbuf) -> (u64) effects(read,trap)\n").encode()
    source=header+t.result()+b"".join(copied)
    graphs=source_contract(source)
    abi=dict(schema="heptakernel.disk-init-current-mm-pending.v1",status="SOURCE_ONLY",export=EXPORT,
        profile=PROFILE,machine_argument_words=5,result="u64",effects=["read","write","trap"],
        arguments=[dict(name="current_admission_status",type="u64"),
          dict(name="context",type="readbuf",bytes=CONTEXT_BYTES),
          dict(name="workspace",type="mutbuf",bytes=WORK_BYTES)],
        ordinary_imports=[dict(name=BOUND,arguments=["u64","readbuf","readbuf"],machine_argument_words=5),
          dict(name=OWNER,arguments=["readbuf","readbuf","readbuf"],machine_argument_words=6)],
        workspace=dict(candidate=[CANDIDATE,CANDIDATE+STATE_BYTES],
            private_staging=[STAGING,STAGING+STATE_BYTES],
            candidate_record=[CANDIDATE+RECORD,CANDIDATE+RECORD+512],
            lease=[0,20480],joint_bundle=[0,65536],observation=[65536,65600],
            capture_ready_offsets=[123040,131912],packet=[132096,522800]),
        input_context=dict(official_pmm=[4096,8192],anonymous_book=[8192,8736],
            unused_first_exec_record=[10240,10752],pool=[40960,53248],boot_claim=[53312,65600]),
        candidate=dict(bytes=STATE_BYTES,record_magic="HKXMM001",record_version=1,phase=1,
            record_offset=RECORD,record_bytes=512,generation="Original anonymous-book generation plus one; explicit no-wrap precheck.",
            roles=["stack","code","data0","data1","data2","data3","user_pd","user_pt"],
            source="Current official PMM/book/opaque state copied from the actual context; eight PAs/arenas copied from the actual unique lease.",
            pmm_or_book_copy_grants_ownership=False,allocation_or_release_authority=False,
            live_context_written=False,lease_consumed=False,record_publication="Private data only; not a live current-MM install."),
        order=["Validate exact descriptor extents without payload access.",
            "Clear all candidate and staging bytes, then consume the full current u64 status.",
            "Call the actual complete joint bound gate on the same context and workspace, then end its read loan.",
            "Require original HKVMC001 v1, an entirely zero original current-MM record, and safe book generation.",
            "Construct private staging from the real current context and lease.",
            "Call the actual original current-MM owner with pool, boot claim and complete staging; end all loans.",
            "On owner refusal clear both regions and forward its complete status.",
            "On success copy all candidate bytes except record magic, clear all staging, then write candidate record magic last."],
        statuses={"0":"Current private phase1 candidate accepted by both real providers.",
            "nonzero_current":"Full u64 forwarded unchanged after clearing output, including positive/high32 values.",
            "nonzero_bound":"Full u64 provider result forwarded; both output regions remain zero.",
            "nonzero_owner":"Full u64 provider result forwarded after both output regions are cleared.",
            "-22":"Invalid descriptor extents, non-bootstrap config, or unsafe generation.",
            "-16":"Original live current-MM record is nonzero; repeated exec is unsupported."},
        invariants=dict(invalid_extent_zero_payload_reads_writes=True,
            exact_extent_failure_candidate_and_staging_zero=True,
            outside_candidate_and_staging_zero_writes=True,context_zero_writes=True,
            lease_and_before_after_zero_writes=True,all_loans_end=True,ready_last=True,
            official_metadata_unchanged=True,independent_copy_not_authority=True),
        caller_preconditions=["The full current zero status comes from the actual admission call on these same root allocations.",
            "Resident stable disjoint roots, one exclusive nonreentrant ownership interval, and the only authoritative eight-frame lease.",
            "No concurrent CPU, DMA, interrupt or PMM mutation across admission, this constructor and any eventual terminal.",
            "Copies of the candidate, metadata, book or lease are comparison data; they create no extra allocations or release rights.",
            "On failure the real composition caller still owns the private lease and must use its original abort protocol when abandoning exec.",
            "Only a separately qualified terminal may consume the authoritative lease, settle old owners, install this state and publish hardware/frame changes.",
            "The candidate must be consumed only with this current zero return; a stale record magic is insufficient."],
        source_sha256=sha(source),source_bytes=len(source),functions=len(graphs),source_graph=graphs,
        pins=PINS,complete_helper_inverse=inverse,complete_graph_stack="UNQUALIFIED",
        compiler_qualified=False,source_data_qualified=False,runtime_qualified=False,
        default_runtime_adopted=False,native_subject_executions=0,guest_executions=0,
        physical_frame_access=False,hardware_publication=False,full_linux_acceptance="HOLD")
    return source,(json.dumps(abi,indent=2,sort_keys=True)+"\n").encode()

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check",action="store_true")
    args=parser.parse_args();source,abi=compose()
    if args.check:
        assert SOURCE.read_bytes()==source and ABI.read_bytes()==abi
    else:
        SOURCE.parent.mkdir(parents=True,exist_ok=True);ABI.parent.mkdir(parents=True,exist_ok=True)
        SOURCE.write_bytes(source);ABI.write_bytes(abi)
    print(json.dumps(dict(source_bytes=len(source),source_sha256=sha(source),
        abi_bytes=len(abi),abi_sha256=sha(abi),complete_helper_inverse=True,
        source_only=True,compiler_qualified=False,runtime_qualified=False),sort_keys=True))

if __name__=="__main__":main()
