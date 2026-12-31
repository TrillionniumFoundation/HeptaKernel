#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author a private, data-only application of the canonical old-MM retirement plan.

All PMM operations target an owned candidate byte buffer.  The real retirement
validator, original PMM, current-MM owner and current usercopy planner are ordinary
imports.  This module neither frees physical pages nor installs a live context.
"""
from __future__ import annotations
import argparse,hashlib,json,re,sys
from pathlib import Path

if sys.flags.optimize or not __debug__:
    raise SystemExit("Retirement application authoring requires assertions")

ROOT=Path(__file__).resolve().parents[1]
SOURCE=ROOT/"src/disk_init_exec_old_mm_retire_apply_v1.hepta"
ABI=ROOT/"compatibility/disk-init-exec-old-mm-retire-apply-v1-abi.json"
EXPORT="native_disk_init_exec_old_mm_retire_apply_v1"
VALIDATE="native_disk_init_exec_old_mm_retire_validate_v1"
PMM="native_disk_init_pmm_pages"
OWNER="native_disk_init_current_mm_ownership_v1"
PLANNER="native_disk_init_current_mm_usercopy_plan_v1"
PROFILE="hepta.hia.program.disjoint.v1"
OWNERS=65600
PLAN=36864
WORK=114688
PLAN_SCRATCH=65600
BEFORE=102464
EXPECTED=106560
REQUEST=110656
REPLY=110688
PLANNER_REQUEST=110720
PLANNER_RESULT=110784
OBSERVATION=111104
MASK=(1<<64)-1
magic=lambda value:int.from_bytes(value.encode("ascii"),"little")
sha=lambda data:hashlib.sha256(data).hexdigest()
PINS={
    "src/disk_init_exec_joint_frames_v1.hepta":"eee53c1a9b5bb70fcc3e67628fe1c98135a6cf85366200c0017a1a9c835b69f5",
    "src/disk_init_exec_old_mm_retire_validate_v1.hepta":"58824f6498bf60f1bfc5acd8d8da6702a1ce2f729e044658ec402da462e856ab",
    "src/disk_init_exec_old_mm_retire_plan_v1.hepta":"5bbed635c8393b307b17c8386e942f4f2b610cd57b82b575fa7a85cfbaa2b7d9",
    "src/disk_init_current_mm_ownership_v1.hepta":"04cd3191ffa2ac8c6e9bbe85c392faf7736ebef4d32df45ed87d5efd85c1e0fb",
    "src/disk_init_current_mm_usercopy_plan_v1.hepta":"0ed26c28498b989303d5933f4056fdcdfa76be42e33e4e4e1b3a63110f2cd473",
    "src/pmm_multi_arena.hepta":"d54243169f450fcec9ebb4dc374a20a8c2ff31cdff49ec654c249786dbf7625c",
}
HELPERS={"xj_read":"ra_read","xj_write":"ra_write","xj_copy":"ra_copy","xj_equal":"ra_equal"}

def functions(source):
    blocks=re.findall(rb"^fn ([A-Za-z0-9_]+)\([^\n]*\n.*?^end\n",source,re.M|re.S)
    bodies=re.findall(rb"^fn [A-Za-z0-9_]+\([^\n]*\n.*?^end\n",source,re.M|re.S)
    assert len(blocks)==len(set(blocks))==len(bodies)
    return {name.decode():body for name,body in zip(blocks,bodies,strict=True)}

class Writer:
    def __init__(self):self.lines=[];self.serial=0
    def line(self,text):self.lines.append(text)
    def v(self,kind,operation):
        self.serial+=1;name="ra_v"+str(self.serial)
        self.line("  "+name+":"+kind+" = "+operation);return name
    def c(self,value,kind="u64"):return self.v(kind,"const() "+json.dumps({"value":value},separators=(",",":")))
    def op(self,kind,operator,*args):return self.v(kind,operator+"("+",".join(args)+")")
    def call(self,kind,name,*args):return self.v(kind,"call("+",".join(args)+") "+json.dumps({"function":name},separators=(",",":")))
    def all(self,values):
        result=self.c(True,"bool")
        for value in values:result=self.op("bool","bool.and",result,value)
        return result
    def eq(self,left,right,kind="u64"):
        return self.op("bool","compare.eq",left,self.c(right,kind) if isinstance(right,int) else right)
    def read(self,root,at):
        return self.call("u64","ra_read",root,self.c(at) if isinstance(at,int) else at,self.c(8))
    def load(self,root,at):
        return self.call("u64","ra_load",root,self.c(at) if isinstance(at,int) else at)
    def write(self,root,at,value):
        return self.call("u64","ra_write",root,self.c(at) if isinstance(at,int) else at,self.c(value) if isinstance(value,int) else value)
    def fill(self,root,at,count):
        offset=self.c(at,"usize");size=self.c(count,"usize");zero=self.c(0,"u8")
        self.line("  _ = buffer.fill_range("+",".join((root,offset,size,zero))+")")
    def borrow(self,kind,root,at,count):
        off=self.c(at,"usize");size=self.c(count,"usize")
        return self.v(kind,("borrow.read_range" if kind=="readbuf" else "borrow.mut_range")+"("+",".join((root,off,size))+")")
    def end(self,view):self.line("  _ = loan.end("+view+")")
    def copy(self,source,at,target,to,count):
        old=self.borrow("readbuf",source,at,count);new=self.borrow("mutbuf",target,to,count)
        self.call("u64","ra_copy",old,new);self.end(new);self.end(old)
    def same(self,root,at,to,count):
        left=self.borrow("readbuf",root,at,count);right=self.borrow("readbuf",root,to,count)
        result=self.call("bool","ra_equal",left,right);self.end(right);self.end(left)
        return result
    def add(self,left,right):
        return self.op("u64","int.add.wrap",left,self.c(right) if isinstance(right,int) else right)
    def result(self):return ("\n".join(self.lines)+"\n").encode()

def entry(t):
    t.line("fn "+EXPORT+"(owners0:readbuf,plan0:readbuf,work0:mutbuf) -> (u64) effects(read,write,trap) entry(start)")
    t.line("block start(owners0:readbuf,plan0:readbuf,work0:mutbuf)")
    okay=t.all([t.eq(t.op("usize","buffer.len",name),size,"usize") for name,size in (("owners0",OWNERS),("plan0",PLAN),("work0",WORK))])
    t.line("  branch "+okay+" validate(owners0,plan0,work0) invalid()")
    t.line("block validate(owners1:readbuf,plan1:readbuf,work1:mutbuf)")
    t.fill("work1",0,WORK)
    scratch=t.borrow("mutbuf","work1",PLAN_SCRATCH,PLAN)
    current=t.call("u64",VALIDATE,"owners1","plan1",scratch);t.end(scratch)
    t.line("  branch "+t.eq(current,0)+" bootstrap(owners1,plan1,work1) failed("+current+",work1)")
    t.line("block bootstrap(owners2:readbuf,plan2:readbuf,work2:mutbuf)")
    generation=t.read("owners2",10304);old=t.read("owners2",8208)
    okay=t.all([t.eq(t.read("owners2",0),magic("HKVMC001")),
        t.eq(t.read("owners2",8),1),t.eq(t.read("owners2",10256),1),
        t.op("bool","compare.ge",generation,t.c(2)),
        t.op("bool","compare.lt",generation,t.c(MASK)),
        t.op("bool","compare.ge",old,t.c(1)),
        t.op("bool","compare.lt",old,t.c(MASK-1)),
        t.eq(generation,t.add(old,1)),
        t.op("bool","compare.ge",t.read("owners2",41008),t.c(8))])
    t.line("  branch "+okay+" copy(owners2,plan2,work2) invalid_clear(work2)")
    t.line("block copy(owners3:readbuf,plan3:readbuf,work3:mutbuf)")
    t.copy("owners3",0,"work3",0,OWNERS)
    result=t.call("u64","ra_releases","plan3","work3")
    t.line("  branch "+t.eq(result,0)+" current(plan3,work3) failed("+result+",work3)")
    t.line("block current(plan4:readbuf,work4:mutbuf)")
    t.call("u64","ra_current","work4")
    pool=t.borrow("readbuf","work4",40960,12288)
    claim=t.borrow("readbuf","work4",53312,12288)
    state=t.borrow("readbuf","work4",4096,8192)
    result=t.call("u64",OWNER,pool,claim,state)
    t.end(state);t.end(claim);t.end(pool)
    t.line("  branch "+t.eq(result,0)+" planner(plan4,work4) failed("+result+",work4)")
    t.line("block planner(plan5:readbuf,work5:mutbuf)")
    result=t.call("u64","ra_plan","work5")
    t.line("  branch "+t.eq(result,0)+" publish(plan5,work5) failed("+result+",work5)")
    t.line("block publish(plan6:readbuf,work6:mutbuf)")
    t.fill("work6",OWNERS,OBSERVATION-OWNERS)
    generation=t.load("work6",10304)
    parity=t.op("u64","bit.and",t.op("u64","int.sub.wrap",generation,t.c(1)),t.c(1))
    table=t.add(t.op("u64","int.mul.wrap",parity,t.c(4096)),32768)
    final_free=t.op("u64","int.sub.wrap",t.load("work6",41008),t.c(8))
    fields={8:1,16:WORK,24:OWNERS,32:PLAN,40:t.read("plan6",40),48:t.read("plan6",64),
        56:generation,64:t.load("work6",40992),72:t.load("work6",41000),80:final_free,
        88:31,96:1,104:0,112:OWNERS,120:2,128:8,136:parity,144:table}
    for at,value in fields.items():t.write("work6",OBSERVATION+at,value)
    t.write("work6",OBSERVATION,magic("HKXRA001"))
    t.line("  ret("+t.c(0)+")")
    t.line("block invalid_clear(invalid_work:mutbuf)")
    t.fill("invalid_work",0,WORK);t.line("  ret("+t.c(MASK-21)+")")
    t.line("block failed(failure:u64,failed_work:mutbuf)")
    t.fill("failed_work",0,WORK);t.line("  ret(failure)")
    t.line("block invalid()")
    t.line("  ret("+t.c(MASK-21)+")");t.line("end")

def load_word(t):
    t.line("fn ra_load(load_root:mutbuf,load_offset:u64) -> (u64) effects(read,trap) entry(start)")
    t.line("block start(load_root:mutbuf,load_offset:u64)")
    view=t.v("readbuf","borrow.read(load_root)")
    value=t.call("u64","ra_read",view,"load_offset",t.c(8));t.end(view)
    t.line("  ret("+value+")");t.line("end")

def releases(t):
    t.line("fn ra_releases(release_plan:readbuf,release_work:mutbuf) -> (u64) effects(read,write,trap) entry(start)")
    t.line("block start(release_plan:readbuf,release_work:mutbuf)")
    count=t.read("release_plan",40)
    okay=t.all([t.op("bool","compare.ge",count,t.c(6)),t.op("bool","compare.le",count,t.c(70))])
    zero=t.c(0)
    t.line("  branch "+okay+" loop(release_plan,release_work,"+count+","+zero+") failure()")
    t.line("block loop(loop_plan:readbuf,loop_work:mutbuf,loop_count:u64,loop_index:u64)")
    more=t.op("bool","compare.lt","loop_index","loop_count")
    t.line("  branch "+more+" one(loop_plan,loop_work,loop_count,loop_index) counted(loop_work)")
    t.line("block one(one_plan:readbuf,one_work:mutbuf,one_count:u64,one_index:u64)")
    result=t.call("u64","ra_release_one","one_plan","one_work","one_index")
    next_index=t.add("one_index",1)
    t.line("  branch "+t.eq(result,0)+" loop(one_plan,one_work,one_count,"+next_index+") refused("+result+")")
    t.line("block counted(counted_work:mutbuf)")
    result=t.call("u64","ra_count","counted_work")
    t.line("  ret("+result+")")
    t.line("block refused(refused_status:u64)")
    t.line("  ret(refused_status)")
    t.line("block failure()")
    t.line("  ret("+t.c(MASK-4)+")");t.line("end")

def release_one(t):
    t.line("fn ra_release_one(one_plan0:readbuf,one_work0:mutbuf,one_slot0:u64) -> (u64) effects(read,write,trap) entry(start)")
    t.line("block start(one_plan0:readbuf,one_work0:mutbuf,one_slot0:u64)")
    record=t.add(t.op("u64","int.mul.wrap","one_slot0",t.c(32)),256)
    address=t.read("one_plan0",t.add(record,16));arena=t.read("one_plan0",t.add(record,24))
    t.copy("one_work0",4096,"one_work0",BEFORE,4096)
    before=t.borrow("readbuf","one_work0",BEFORE,4096)
    expected=t.borrow("mutbuf","one_work0",EXPECTED,4096)
    result=t.call("u64","ra_expect",before,expected,address,arena)
    t.end(expected);t.end(before)
    t.line("  branch "+t.eq(result,0)+" invoke(one_work0,"+address+","+arena+") failure()")
    t.line("block invoke(invoke_work:mutbuf,invoke_pa:u64,invoke_arena:u64)")
    for at,value in ((0,1),(8,"invoke_pa"),(16,0),(24,0)):t.write("invoke_work",REQUEST+at,value)
    t.fill("invoke_work",REPLY,24)
    request=t.borrow("readbuf","invoke_work",REQUEST,32)
    reply=t.borrow("mutbuf","invoke_work",REPLY,24)
    metadata=t.borrow("mutbuf","invoke_work",4096,4096)
    status=t.call("u32","ra_invoke",request,reply,metadata)
    t.end(metadata);t.end(reply);t.end(request)
    t.line("  branch "+t.eq(status,0,"u32")+" reply(invoke_work,invoke_pa,invoke_arena) failure()")
    t.line("block reply(reply_work:mutbuf,reply_pa:u64,reply_arena:u64)")
    okay=t.all([t.eq(t.load("reply_work",REPLY),0),
        t.eq(t.load("reply_work",REPLY+8),"reply_pa"),
        t.eq(t.load("reply_work",REPLY+16),"reply_arena")])
    t.line("  branch "+okay+" compare(reply_work) failure()")
    t.line("block compare(compare_work:mutbuf)")
    same=t.same("compare_work",4096,EXPECTED,4096)
    t.line("  branch "+same+" success() failure()")
    t.line("block success()")
    t.line("  ret("+t.c(0)+")")
    t.line("block failure()")
    t.line("  ret("+t.c(MASK-4)+")");t.line("end")

def expected_release(t):
    t.line("fn ra_expect(expect_before:readbuf,expect_after:mutbuf,expect_pa:u64,expect_arena:u64) -> (u64) effects(read,write,trap) entry(start)")
    t.line("block start(expect_before:readbuf,expect_after:mutbuf,expect_pa:u64,expect_arena:u64)")
    count=t.read("expect_before",16)
    okay=t.all([t.op("bool","compare.ge",count,t.c(1)),
        t.op("bool","compare.le",count,t.c(32)),
        t.op("bool","compare.lt","expect_arena",count),
        t.eq(t.op("u64","bit.and","expect_pa",t.c(4095)),0),
        t.op("bool","compare.lt","expect_pa",t.c(1<<52))])
    t.line("  branch "+okay+" offsets(expect_before,expect_after,expect_pa,expect_arena,"+count+") failure()")
    t.line("block offsets(offset_before:readbuf,offset_after:mutbuf,offset_pa:u64,offset_arena:u64,offset_count:u64)")
    at=t.add(t.op("u64","int.mul.wrap","offset_arena",t.c(8)),24)
    begin=t.read("offset_before",at);end=t.read("offset_before",t.add(at,8))
    minimum=t.add(t.op("u64","int.mul.wrap","offset_count",t.c(8)),32)
    okay=t.all([t.op("bool","compare.ge",begin,minimum),
        t.op("bool","compare.le",begin,t.c(4096-64)),
        t.op("bool","compare.le",end,t.c(4096)),
        t.op("bool","compare.ge",end,t.add(begin,64))])
    t.line("  branch "+okay+" geometry(offset_before,offset_after,offset_pa,"+begin+","+end+") failure()")
    t.line("block geometry(geometry_before:readbuf,geometry_after:mutbuf,geometry_pa:u64,geometry_begin:u64,geometry_end:u64)")
    pages=t.read("geometry_before",t.add("geometry_begin",8))
    base=t.read("geometry_before",t.add("geometry_begin",16))
    reserved=t.read("geometry_before",t.add("geometry_begin",24))
    free=t.read("geometry_before",t.add("geometry_begin",32))
    bitmap_bytes=t.op("u64","int.shr.checked",t.add(pages,7),t.c(3))
    full=t.add(t.add("geometry_begin",64),bitmap_bytes)
    okay=t.all([t.op("bool","compare.ge",pages,t.c(1)),
        t.op("bool","compare.le",pages,t.c(65536)),
        t.eq(t.op("u64","bit.and",base,t.c(4095)),0),
        t.op("bool","compare.lt",base,t.c(1<<52)),
        t.op("bool","compare.ge","geometry_pa",base),
        t.op("bool","compare.le",reserved,pages),
        t.op("bool","compare.lt",free,t.op("u64","int.sub.wrap",pages,reserved)),
        t.op("bool","compare.le",full,"geometry_end")])
    index=t.op("u64","int.shr.checked",t.op("u64","int.sub.wrap","geometry_pa",base),t.c(12))
    okay=t.all([okay,t.op("bool","compare.ge",index,reserved),t.op("bool","compare.lt",index,pages)])
    t.line("  branch "+okay+" bitmap(geometry_before,geometry_after,geometry_begin,"+index+","+free+") failure()")
    t.line("block bitmap(bitmap_before:readbuf,bitmap_after:mutbuf,bitmap_begin:u64,bitmap_index:u64,bitmap_free:u64)")
    offset=t.add(t.add("bitmap_begin",64),t.op("u64","int.shr.checked","bitmap_index",t.c(3)))
    bit=t.op("u64","bit.and","bitmap_index",t.c(7))
    mask=t.op("u64","int.shl.checked",t.c(1),bit)
    at=t.v("usize","int.cast("+offset+") "+json.dumps({"mode":"wrap"},separators=(",",":")))
    old=t.op("u8","buffer.load","bitmap_before",at)
    small_mask=t.v("u8","int.cast("+mask+") "+json.dumps({"mode":"wrap"},separators=(",",":")))
    used=t.op("u8","bit.and",old,small_mask)
    okay=t.eq(used,small_mask)
    next_byte=t.op("u8","bit.xor",old,small_mask)
    free_at=t.add("bitmap_begin",32)
    next_free=t.add("bitmap_free",1)
    t.line("  branch "+okay+" write(bitmap_before,bitmap_after,"+at+","+next_byte+","+free_at+","+next_free+") failure()")
    t.line("block write(write_before:readbuf,write_after:mutbuf,write_at:usize,write_byte:u8,write_free_at:u64,write_free:u64)")
    # Start from every byte of every arena plus the unused capacity tail.
    t.call("u64","ra_copy","write_before","write_after")
    t.line("  _ = buffer.store(write_after,write_at,write_byte)")
    t.write("write_after","write_free_at","write_free")
    t.line("  ret("+t.c(0)+")")
    t.line("block failure()")
    t.line("  ret("+t.c(MASK-4)+")");t.line("end")

def invoke_pmm(t):
    t.line("fn ra_invoke(pmm_request:readbuf,pmm_reply:mutbuf,pmm_metadata:mutbuf) -> (u32) effects(read,write,trap) entry(start)")
    t.line("block start(pmm_request:readbuf,pmm_reply:mutbuf,pmm_metadata:mutbuf)")
    count=t.load("pmm_metadata",16)
    okay=t.all([t.eq(t.op("usize","buffer.len","pmm_metadata"),4096,"usize"),
        t.op("bool","compare.ge",count,t.c(1)),t.op("bool","compare.le",count,t.c(32))])
    t.line("  branch "+okay+" extent(pmm_request,pmm_reply,pmm_metadata,"+count+") invalid()")
    t.line("block extent(extent_request:readbuf,extent_reply:mutbuf,extent_metadata:mutbuf,extent_count:u64)")
    step=t.op("u64","int.mul.wrap","extent_count",t.c(8))
    used=t.load("extent_metadata",t.add(step,24))
    okay=t.all([t.op("bool","compare.ge",used,t.add(step,32)),
        t.op("bool","compare.le",used,t.c(4096))])
    t.line("  branch "+okay+" call(extent_request,extent_reply,extent_metadata,"+used+") invalid()")
    t.line("block call(call_request:readbuf,call_reply:mutbuf,call_metadata:mutbuf,call_used:u64)")
    at=t.c(0,"usize")
    size=t.v("usize","int.cast(call_used) "+json.dumps({"mode":"wrap"},separators=(",",":")))
    prefix=t.op("mutbuf","borrow.mut_range","call_metadata",at,size)
    result=t.call("u32",PMM,"call_request","call_reply",prefix);t.end(prefix)
    t.line("  ret("+result+")")
    t.line("block invalid()")
    t.line("  ret("+t.c(4,"u32")+")");t.line("end")

def count_pmm(t):
    t.line("fn ra_count(count_work:mutbuf) -> (u64) effects(read,write,trap) entry(start)")
    t.line("block start(count_work:mutbuf)")
    t.copy("count_work",4096,"count_work",BEFORE,4096)
    for at,value in ((0,2),(8,0),(16,0),(24,0)):t.write("count_work",REQUEST+at,value)
    t.fill("count_work",REPLY,24)
    request=t.borrow("readbuf","count_work",REQUEST,32)
    reply=t.borrow("mutbuf","count_work",REPLY,24)
    metadata=t.borrow("mutbuf","count_work",4096,4096)
    status=t.call("u32","ra_invoke",request,reply,metadata)
    t.end(metadata);t.end(reply);t.end(request)
    t.line("  branch "+t.eq(status,0,"u32")+" reply(count_work) failure()")
    t.line("block reply(count_reply_work:mutbuf)")
    final_free=t.op("u64","int.sub.wrap",t.load("count_reply_work",41008),t.c(8))
    okay=t.all([t.eq(t.load("count_reply_work",REPLY),0),
        t.eq(t.load("count_reply_work",REPLY+8),final_free),
        t.eq(t.load("count_reply_work",REPLY+16),MASK)])
    t.line("  branch "+okay+" compare(count_reply_work) failure()")
    t.line("block compare(count_compare_work:mutbuf)")
    same=t.same("count_compare_work",4096,BEFORE,4096)
    t.line("  branch "+same+" success() failure()")
    t.line("block success()")
    t.line("  ret("+t.c(0)+")")
    t.line("block failure()")
    t.line("  ret("+t.c(MASK-4)+")");t.line("end")

def current(t):
    t.line("fn ra_current(current_work:mutbuf) -> (u64) effects(read,write,trap) entry(start)")
    t.line("block start(current_work:mutbuf)")
    generation=t.load("current_work",10304)
    previous=t.op("u64","int.sub.wrap",generation,t.c(1))
    parity=t.op("u64","bit.and",previous,t.c(1))
    user_pd=t.load("current_work",10416)
    used=t.load("current_work",40992);arenas=t.load("current_work",41000)
    free=t.op("u64","int.sub.wrap",t.load("current_work",41008),t.c(8))
    t.write("current_work",0,magic("HKXMC001"))
    t.write("current_work",56,user_pd)
    t.write("current_work",10256,2)
    t.fill("current_work",8192,544)
    for at,value in ((0,magic("HKVM0001")),(8,1),(16,generation),(24,64)):
        t.write("current_work",8192+at,value)
    t.fill("current_work",256,128)
    for at,value in ((8,1),(16,generation),(24,parity),(32,used),(40,arenas),
                     (48,0),(56,free),(64,0),(72,59),(80,0),(88,0),(96,previous)):
        t.write("current_work",256+at,value)
    t.write("current_work",256,magic("HKXMR001"))
    # Only the generation-selected table comparison copy becomes empty.
    # The other table copy is historical and is never scanned as ownership.
    t.line("  branch "+t.eq(parity,0)+" table_a(current_work) table_b(current_work)")
    t.line("block table_a(table_a_work:mutbuf)")
    t.fill("table_a_work",32768,4096)
    t.line("  jump done()")
    t.line("block table_b(table_b_work:mutbuf)")
    t.fill("table_b_work",36864,4096)
    t.line("  jump done()")
    t.line("block done()")
    t.line("  ret("+t.c(0)+")");t.line("end")

def planner(t):
    t.line("fn ra_plan(plan_work:mutbuf) -> (u64) effects(read,write,trap) entry(start)")
    t.line("block start(plan_work:mutbuf)")
    t.fill("plan_work",PLANNER_REQUEST,64)
    t.fill("plan_work",PLANNER_RESULT,192)
    t.write("plan_work",PLANNER_REQUEST,magic("HKUCQ001"))
    t.write("plan_work",PLANNER_REQUEST+8,1)
    # mx_entry calls complete mx_owners before its zero-count branch.
    request=t.borrow("readbuf","plan_work",PLANNER_REQUEST,64)
    owners=t.borrow("readbuf","plan_work",0,OWNERS)
    result=t.borrow("mutbuf","plan_work",PLANNER_RESULT,192)
    status=t.call("u64",PLANNER,request,owners,result)
    t.end(result);t.end(owners);t.end(request)
    t.line("  branch "+t.eq(status,0)+" grammar(plan_work) forward("+status+")")
    t.line("block grammar(grammar_work:mutbuf)")
    generation=t.load("grammar_work",10304)
    t.fill("grammar_work",BEFORE,192)
    t.write("grammar_work",BEFORE,magic("HKUCP002"))
    t.write("grammar_work",BEFORE+8,2)
    t.write("grammar_work",BEFORE+56,generation)
    same=t.same("grammar_work",PLANNER_RESULT,BEFORE,192)
    t.line("  branch "+same+" success() failure()")
    t.line("block success()")
    t.line("  ret("+t.c(0)+")")
    t.line("block forward(planner_status:u64)")
    t.line("  ret(planner_status)")
    t.line("block failure()")
    t.line("  ret("+t.c(MASK-4)+")");t.line("end")

def source_contract(raw):
    fs=functions(raw)
    expected={EXPORT,"ra_load","ra_releases","ra_release_one","ra_expect","ra_invoke","ra_count","ra_current","ra_plan",*HELPERS.values()}
    assert set(fs)==expected
    assert not re.search(rb"x86\.|effects\([^)]*privilege|buffer\.alloc",raw)
    signatures={}
    for name,args,result in re.findall(rb"^import ([A-Za-z0-9_]+)\(([^)]*)\) -> \(([^)]*)\)",raw,re.M):
        signatures[name.decode()]=([x.decode() for x in args.split(b",") if x],result.decode())
    imports={VALIDATE:([ "readbuf","readbuf","mutbuf"],"u64"),
             PMM:(["readbuf","mutbuf","mutbuf"],"u32"),
             OWNER:(["readbuf","readbuf","readbuf"],"u64"),
             PLANNER:(["readbuf","readbuf","mutbuf"],"u64")}
    assert signatures==imports
    for name,body in fs.items():
        header=re.match(rb"fn ([A-Za-z0-9_]+)\(([^)]*)\) -> \(([^)]*)\)",body)
        signatures[name]=([x.split(b":")[1].decode() for x in header[2].split(b",") if x],header[3].decode())
    assert signatures[EXPORT]==(["readbuf","readbuf","mutbuf"],"u64")
    graphs={};call_graph={}
    for name,body in fs.items():
        blocks=re.findall(rb"^block ([A-Za-z0-9_]+)\(([^)]*)\)\n",body,re.M)
        parameters={label.decode():[tuple(y.decode().split(":")) for y in args.split(b",") if y] for label,args in blocks}
        assert len(parameters)==len(blocks),(name,"duplicate labels")
        labels=set(parameters)
        parameter_names=[value for pairs in parameters.values() for value,_ in pairs]
        assert len(parameter_names)==len(set(parameter_names)),(name,"duplicate block parameter")
        pieces=re.split(rb"^block ([A-Za-z0-9_]+)\([^)]*\)\n",body,flags=re.M)
        edges={};calls=set();defined=set(parameter_names);borrow_count=0
        for i in range(1,len(pieces),2):
            label=pieces[i].decode();text=pieces[i+1].decode()
            local=dict(parameters[label]);loans=set();targets=set();terminal=False
            for line in text.splitlines():
                if not line or line=="end":continue
                assert not terminal,(name,label,"instruction after terminal")
                declaration=re.fullmatch(r"  ([A-Za-z0-9_]+):([A-Za-z0-9_]+) = ([A-Za-z0-9_.]+)\(([^)]*)\)(?: (.*))?",line)
                effect=re.fullmatch(r"  _ = ([A-Za-z0-9_.]+)\(([^)]*)\)",line)
                if declaration or effect:
                    if declaration:
                        value,kind,op,argtext,attribute=declaration.groups()
                        assert value not in defined,(name,"duplicate SSA",value)
                    else:
                        op,argtext=effect.groups();value=kind=attribute=None
                    args=argtext.split(",") if argtext else []
                    assert all(arg in local for arg in args),(name,label,"nonlocal operand",args)
                    if op=="call":
                        target=json.loads(attribute)["function"]
                        assert target in signatures,(name,"unknown callee",target)
                        required,result=signatures[target]
                        assert [local[arg] for arg in args]==required,(name,target,"argument kinds")
                        assert kind==result,(name,target,"result kind")
                        calls.add(target)
                    if op.startswith("borrow."):
                        assert value is not None
                        loans.add(value);borrow_count+=1
                    if op=="loan.end":
                        assert len(args)==1 and args[0] in loans,(name,"loan not local")
                        loans.remove(args[0])
                    if declaration:
                        local[value]=kind;defined.add(value)
                    continue
                jump=re.fullmatch(r"  jump ([A-Za-z0-9_]+)\(([^)]*)\)",line)
                branch=re.fullmatch(r"  branch ([A-Za-z0-9_]+) ([A-Za-z0-9_]+)\(([^)]*)\) ([A-Za-z0-9_]+)\(([^)]*)\)",line)
                ret=re.fullmatch(r"  ret\(([A-Za-z0-9_]+)\)",line)
                assert jump or branch or ret,(name,label,"unknown source form",line)
                assert not loans,(name,label,"loan crosses block exit",loans)
                if ret:
                    assert local.get(ret[1])==signatures[name][1],(name,"return kind")
                    outgoing=[]
                elif jump:outgoing=[jump.groups()]
                else:
                    assert local.get(branch[1])=="bool",(name,"branch kind")
                    outgoing=[(branch[2],branch[3]),(branch[4],branch[5])]
                for target,argtext in outgoing:
                    args=argtext.split(",") if argtext else []
                    assert target in labels
                    assert all(arg in local for arg in args),(name,label,"edge operand")
                    assert [local[arg] for arg in args]==[kind for _,kind in parameters[target]],(name,label,target,"edge kinds")
                    targets.add(target)
                terminal=True
            assert terminal,(name,label,"missing terminal")
            edges[label]=targets
        begin=re.search(rb"entry\(([A-Za-z0-9_]+)\)",body)[1].decode()
        found=set();pending=[begin]
        while pending:
            label=pending.pop()
            if label in found:continue
            found.add(label);pending.extend(edges[label]-found)
        assert found==labels,(name,"unreachable blocks",labels-found)
        graphs[name]=dict(blocks=len(labels),all_reachable=True,unique_ssa_and_block_parameters=True,
            block_edge_and_call_kinds_checked=True,lexical_borrows=borrow_count,
            no_local_loan_crosses_block_exit=True)
        call_graph[name]=calls
    found=set();pending=[EXPORT]
    while pending:
        name=pending.pop()
        if name in found or name not in fs:continue
        found.add(name);pending.extend(call_graph[name]-found)
    assert found==set(fs),("unreachable functions",set(fs)-found)
    called=set().union(*call_graph.values())
    assert set(imports)<=called
    return graphs

def compose():
    for path,want in PINS.items():assert sha((ROOT/path).read_bytes())==want,path
    original=(ROOT/"src/disk_init_exec_joint_frames_v1.hepta").read_bytes()
    fs=functions(original);copied=[];inverse={}
    for old,new in HELPERS.items():
        body=fs[old]
        changed=re.sub(rb"\b"+old.encode()+rb"\b",new.encode(),body)
        restored=re.sub(rb"\b"+new.encode()+rb"\b",old.encode(),changed)
        assert restored==body and changed!=body
        copied.append(changed)
        inverse[old]=dict(private_name=new,bytes=len(body),sha256=sha(body),complete_inverse_equal=True)
    t=Writer()
    for author in (entry,load_word,releases,release_one,expected_release,invoke_pmm,count_pmm,current,planner):author(t)
    header=("hia-asm.v1 "+PROFILE+" selfhost_elf\nexports("+EXPORT+")\n"
        "import "+VALIDATE+"(readbuf,readbuf,mutbuf) -> (u64) effects(read,write,trap)\n"
        "import "+PMM+"(readbuf,mutbuf,mutbuf) -> (u32) effects(read,write,trap)\n"
        "import "+OWNER+"(readbuf,readbuf,readbuf) -> (u64) effects(read,trap)\n"
        "import "+PLANNER+"(readbuf,readbuf,mutbuf) -> (u64) effects(read,write,trap)\n").encode()
    source=header+t.result()+b"".join(copied)
    graphs=source_contract(source)
    layout=[
        ("candidate_owners",0,OWNERS),("canonical_plan_scratch",PLAN_SCRATCH,PLAN),
        ("complete_metadata_before",BEFORE,4096),("complete_metadata_expected",EXPECTED,4096),
        ("pmm_request",REQUEST,32),("pmm_reply",REPLY,24),
        ("planner_request",PLANNER_REQUEST,64),("planner_result",PLANNER_RESULT,192),
        ("observation",OBSERVATION,256)]
    assert all(0<=at<at+size<=WORK for _,at,size in layout)
    assert all(a+size<=b for (_,a,size),(_,b,_) in zip(layout,layout[1:]))
    planner_source=(ROOT/"src/disk_init_current_mm_usercopy_plan_v1.hepta").read_bytes()
    mx=functions(planner_source)["mx_entry"]
    assert mx.index(b'{"function":"mx_owners"}')<mx.index(b"block admitted(")<mx.index(b"block empty(")
    abi=dict(schema="heptakernel.disk-init-exec-old-mm-retire-apply.v1",status="SOURCE_ONLY",
        export=EXPORT,profile=PROFILE,result="u64",effects=["read","write","trap"],machine_argument_words=6,
        arguments=[dict(name="owners",type="readbuf",bytes=OWNERS),
            dict(name="retirement_plan",type="readbuf",bytes=PLAN),
            dict(name="private_work",type="mutbuf",bytes=WORK)],
        ordinary_imports=[
            dict(name=VALIDATE,arguments=["readbuf","readbuf","mutbuf"],result="u64",machine_argument_words=6),
            dict(name=PMM,arguments=["readbuf","mutbuf","mutbuf"],result="u32",machine_argument_words=6),
            dict(name=OWNER,arguments=["readbuf","readbuf","readbuf"],result="u64",machine_argument_words=6),
            dict(name=PLANNER,arguments=["readbuf","readbuf","mutbuf"],result="u64",machine_argument_words=6)],
        work_layout={name:dict(offset=at,bytes=size,end=at+size) for name,at,size in layout},
        layout_note="Two complete 4096-byte metadata scratch roots; actual after bytes are the candidate [4096,8192). No third 4096-byte scratch is assumed.",
        input_binding=dict(current_validator_return=True,canonical_inventory_bytes=PLAN,
            original_plan_retained=True,original_owners_retained=True,first_exec_phase=1,
            requires_current_return_before_payload_copy=True,separate_scalar_status_argument=False,
            validation="Actual validator rebuilds the complete canonical plan from these same owners, calls the actual phase1 owner, and compares all 36864 bytes."),
        pmm=dict(source="src/pmm_multi_arena.hepta",source_sha256=PINS["src/pmm_multi_arena.hepta"],
            operations=["1 release one canonical PA", "2 count final free frames"],
            request_bytes=32,reply_bytes=24,metadata_capacity_bytes=4096,
            provider_metadata_extent="Last offset from the actual arena-offset table; exactly the original used prefix.",
            maximum_releases=70,minimum_releases=6,maximum_provider_calls=71,
            expected_transition="Copy all 4096 before bytes, clear exactly the occupied selected dynamic-page bit, increment exactly that arena's free word, preserve every other arena/header/padding/capacity byte.",
            checks=["Full u32 call result is zero.","Full u64 reply status is zero.",
                "Release reply PA and arena both equal the canonical record.",
                "Complete actual 4096 metadata equals independently constructed expected bytes after every release.",
                "Final count reply equals pristine pool free minus eight, arena is UINT64_MAX, and complete metadata is unchanged."],
            physical_allocator_or_frame_release=False,mid_release_complete_owner_required=False),
        final_candidate=dict(bytes=OWNERS,configuration_magic="HKXMC001",configuration_version=1,
            record_magic="HKXMM001",record_phase=2,record_generation="Original pending exec_generation is retained.",
            user_pd="Config word56 is current frame6, already bound by the canonical owner.",
            anonymous_book=dict(offset=8192,bytes=544,magic="HKVM0001",version=1,capacity=64,all_slots_zero=True,
                generation="Original pending exec_generation, equal to the original book generation plus one."),
            publication=dict(offset=256,bytes=128,magic="HKXMR001",version=1,last_kind=59,
                generation="exec_generation",previous_generation="exec_generation-1",active_parity="(exec_generation-1)&1",
                live=0,result=0,first=0,pages=0,free="Pristine pool free minus eight."),
            anonymous_table_copy="Only the generation-selected [32768,36864) or [36864,40960) comparison copy is zeroed. The other full 4096 bytes are retained.",
            historical_pool_and_boot_claim_unchanged=True,
            actual_final_owner_called=True,actual_current_planner_called=True,
            planner_request=[ "HKUCQ001",1,0,0,0,0,0,0 ],
            planner_complete_owner_before_zero_count=True,
            planner_result="Complete 192-byte HKUCP002/version2 zero-segment response with exact exec_generation; all remaining bytes zero.",
            physical_table_installation=False,old_frames_physically_freed=False),
        observation=dict(offset=OBSERVATION,bytes=256,magic="HKXRA001",version=1,magic_last=True,
            fields={0:"magic",8:"version",16:"work bytes",24:"owners bytes",32:"plan bytes",40:"retired-record count",
                48:"original book generation",56:"exec generation",64:"PMM used extent",72:"arena count",
                80:"final free",88:"completed private validation stages=31",96:"data-only=1",104:"candidate offset=0",
                112:"candidate bytes",120:"candidate record phase=2",128:"preserved current frames=8",
                136:"selected anonymous-table parity",144:"selected anonymous-table comparison offset"},
            remaining_bytes_zero=True,allocation_release_or_transfer_authority=False,current_zero_return_required=True),
        statuses={"0":"This call produced a private phase2 data candidate accepted by both actual final validators.",
            "-22":"Wrong extents (no payload access/write), or non-bootstrap/unsafe generation (full output clear).",
            "-5":"Invalid canonical release bounds, any PMM nonzero/protocol/transition mismatch, or final planner result mismatch; full output clear.",
            "ordinary_provider_nonzero":"Actual validator, owner and planner u64 statuses are forwarded unchanged after full output clear."},
        invariant_scope=dict(invalid_extents_zero_payload_reads_writes=True,all_valid_extent_failures_full_output_zero=True,
            input_roots_zero_writes=True,live_context_zero_writes=True,private_candidate_only=True,
            complete_all_arena_transition_comparison=True,ready_last=True,all_local_loans_end_before_exit=True,
            copied_plan_or_metadata_confers_rights=False),
        caller_obligations=[
            "The two read roots and writable private root are resident, stable and disjoint for this complete nonreentrant operation.",
            "The first-exec pending record and canonical plan are bound to the same official snapshot and unique eight-frame lease; this function revalidates bytes but does not mint authority.",
            "Current successful return and this exact candidate allocation are required; cached magic alone is not an admissible result.",
            "The live PMM, live anonymous book/tables, active translations, saved syscall frame, FD/pin/NONBLOCK state and authoritative lease remain untouched.",
            "Only a separately qualified terminal may settle old access, install selected empty-table bytes, publish the candidate metadata/MM record and consume the unique joint lease.",
            "A caller must never copy this speculative phase2 PMM state to live memory before old mappings/access and the corresponding physical allocation authority are settled.",
            "Failure clears private comparison bytes; responsibility for aborting or handing off the real joint lease remains with the actual composition owner."],
        source_sha256=sha(source),source_bytes=len(source),functions=len(graphs),source_graph=graphs,
        pins=PINS,complete_helper_inverse=inverse,
        source_shape_checks="Closed ordinary call signatures, typed block edges, unique SSA, reachable functions/blocks, lexical loan endings and disjoint fixed workspace intervals. Not compiler or functional qualification.",
        compiler_qualified=False,source_data_qualified=False,complete_graph_stack="UNQUALIFIED",
        runtime_qualified=False,default_runtime_adopted=False,native_subject_executions=0,guest_executions=0,
        physical_memory_access=False,hardware_publication=False,full_linux_acceptance="HOLD")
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
        source_only=True,compiler_qualified=False,source_data_qualified=False,
        runtime_qualified=False),sort_keys=True))

if __name__=="__main__":main()
