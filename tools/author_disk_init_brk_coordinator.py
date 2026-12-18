#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author the isolated two-book heap coordinator as HIA, never machine code."""
from __future__ import annotations
import argparse,hashlib,json,re
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
BASE_COMMIT="94056ce962519c1dafe978e1f77e684b0e3e4241"
SOURCE=ROOT/"src/disk_init_brk_coordinator.hepta"
ABI=ROOT/"compatibility/disk-init-brk-coordinator-abi.json"
LEGACY=ROOT/"src/disk_init_anon_coordinator.hepta"
SHARED=ROOT/"compatibility/disk-init-shared-vm-v2.json"
PROFILE="hepta.hia.program.vmviews.v1"
HEAP=0x40008000
HEAP_END=0x40048000
MAX=(1<<64)-1
CONFIG_WORDS={184:752,192:8736,200:16928,208:2048,216:24576,
    224:HEAP,232:HEAP_END,240:5184,248:0}
IMPORTS={
    "native_disk_init_combined_ownership":(["readbuf","readbuf","readbuf"],"u64",["read","trap"]),
    "native_disk_init_brk_init":(["readbuf","mutbuf","u64"],"u64",["read","write","trap"]),
    "native_disk_init_brk_plan":(["readbuf","mutbuf","u64"],"u64",["read","write","trap"]),
    "native_disk_init_brk_finish":(["mutbuf","readbuf","u64"],"u64",["read","write","trap"]),
    "native_disk_init_brk_shadow":(["readbuf","mutbuf","mutbuf"],"u64",["read","write","trap"]),
    "native_disk_init_pmm_pages":(["readbuf","mutbuf","mutbuf"],"u32",["read","write","trap"]),
    "native_disk_init_anon_publish":(["readbuf","mutbuf","readbuf"],"u64",["privilege","read","write","trap"]),
    "native_disk_init_anon_zero":(["readbuf","readbuf","readbuf"],"u64",["privilege","read","write","trap"]),
}
EXPORTS={
    "native_disk_init_brk_attach":(["readbuf","mutbuf","u64"],"u64",["read","write","trap"]),
    "native_disk_init_brk_syscall":(["readbuf","readbuf","mutbuf"],"u64",["privilege","read","write","trap"]),
}
sha=lambda raw:hashlib.sha256(raw).hexdigest()
magic=lambda s:int.from_bytes(s.encode(),"little")

class Text:
    def __init__(self):self.lines=[];self.serial=0
    def line(self,line):self.lines.append(line)
    def value(self,kind,expr):
        self.serial+=1;name="bc_v"+str(self.serial)
        self.line("  "+name+":"+kind+" = "+expr);return name
    def c(self,value,kind="u64"):
        return self.value(kind,"const() "+json.dumps({"value":value},separators=(",",":")))
    def op(self,kind,operation,*args):return self.value(kind,operation+"("+",".join(args)+")")
    def call(self,kind,name,*args):
        return self.value(kind,"call("+",".join(args)+') {"function":"'+name+'"}')
    def read(self,root,at,mutable=False):
        offset=self.c(at) if isinstance(at,int) else at
        return self.call("u64","bc_work_read",root,offset) if mutable else self.call("u64","bc_read",root,offset,self.c(8))
    def write(self,root,at,value):
        return self.call("u64","bc_write",root,self.c(at) if isinstance(at,int) else at,value)
    def all(self,checks):
        assert checks
        result=checks[0]
        for check in checks[1:]:result=self.op("bool","bool.and",result,check)
        return result
    def eq(self,left,right):return self.op("bool","compare.eq",left,right)
    def field(self,root,at,value,mutable=False):
        return self.eq(self.read(root,at,mutable),self.c(value))
    def borrow(self,kind,root,at,size):
        return self.value(kind,"borrow."+("read_range" if kind=="readbuf" else "mut_range")+
            "("+",".join([root,self.c(at,"usize"),self.c(size,"usize")])+")")
    def end(self,loan):self.line("  _ = loan.end("+loan+")")
    def copy(self,root,source,destination,size):
        read=self.borrow("readbuf",root,source,size);write=self.borrow("mutbuf",root,destination,size)
        self.call("u64","bc_copy",read,write);self.end(write);self.end(read)
    def copy_between(self,readroot,source,writeroot,destination,size):
        read=self.borrow("readbuf",readroot,source,size);write=self.borrow("mutbuf",writeroot,destination,size)
        self.call("u64","bc_copy",read,write);self.end(write);self.end(read)
    def clear(self,root,at,size):
        loan=self.borrow("mutbuf",root,at,size);self.call("u64","bc_clear",loan);self.end(loan)
    def empty(self,root,at,size):
        loan=self.borrow("readbuf",root,at,size);value=self.call("bool","bc_empty",loan);self.end(loan);return value
    def function(self,name,parameters,result="u64",effects="read,write,trap"):
        self.line("fn "+name+"("+parameters+") -> ("+result+") effects("+effects+") entry(start)")
        self.line("block start("+parameters+")")
    def block(self,name,parameters=""):self.line("block "+name+"("+parameters+")")
    def ret(self,value):self.line("  ret("+value+")")
    def done(self):self.line("end")
    def text(self):
        # Block parameters are alpha-renamed into a function-wide SSA namespace.
        output=[];name=None;mapping={}
        def parameters(spec,block):
            result=[];bindings={}
            for field in spec.split(",") if spec else []:
                key,kind=field.split(":");unique=name+"__"+block+"__"+key
                bindings[key]=unique;result.append(unique+":"+kind)
            return ",".join(result),bindings
        for line in self.lines:
            match=re.match(r"^fn ([A-Za-z0-9_]+)\(([^)]*)\)",line)
            if match:
                name=match[1];params,mapping=parameters(match[2],"start")
                line=line[:match.start(2)]+params+line[match.end(2):]
            else:
                match=re.match(r"^block ([A-Za-z0-9_]+)\(([^)]*)\)",line)
                if match:
                    params,mapping=parameters(match[2],match[1])
                    line=line[:match.start(2)]+params+line[match.end(2):]
                elif line.startswith("  "):
                    line=re.sub(r"\bbc_v([0-9]+)\b",lambda m:name+"__v"+m[1],line)
                    def arguments(match):
                        return "("+",".join(mapping.get(x,x) for x in match[1].split(","))+")"
                    line=re.sub(r"\(([^()]*)\)",arguments,line)
                    branch=re.match(r"  branch ([A-Za-z0-9_]+) ",line)
                    if branch and branch[1] in mapping:
                        line=line[:branch.start(1)]+mapping[branch[1]]+line[branch.end(1):]
            output.append(line)
        return "\n".join(output)+"\n"

def function(raw,name):
    start=raw.index(("fn "+name+"(").encode())
    end=raw.find(b"\nfn ",start+1)
    return raw[start:len(raw) if end<0 else end].rstrip(b"\n")+b"\n"

def retained_functions():
    original=LEGACY.read_bytes()
    assert sha(original)=="d093be67087e2a7c25a88b3669de11d2ca306ea4f597cfeb4952adbfa20c8504"
    names=["ac_numeric","ac_disjoint","ac_read","ac_write","ac_work_read","ac_empty","ac_copy",
        "ac_pmm_request","ac_pmm","ac_pmm_exact","ac_count","ac_zero","ac_zero_exact",
        "ac_allocate","ac_live_table","ac_table_matches","ac_config","ac_state","ac_release"]
    renames={name:"bc_"+name[3:] for name in names}
    renames["ac_config"]="bc_config_v1";renames["ac_state"]="bc_state_v1"
    def rename(raw):
        for old,new in renames.items():
            raw=raw.replace(("fn "+old+"(").encode(),("fn "+new+"(").encode())
            raw=raw.replace(('"function":"'+old+'"').encode(),('"function":"'+new+'"').encode())
        return raw
    emitted=[];lineage={}
    for name in names:
        before=function(original,name);after=rename(before);adaptation="private function and local call names only"
        if name=="ac_release":
            a=b'ac_release__v7:u64 = const() {"value":8224}'
            b=b'ac_release__v7:u64 = const() {"value":8768}'
            assert after.count(a)==1;after=after.replace(a,b)
            adaptation="private names plus exactly one live-book slot base: 8224 to 8768"
        emitted.append(after)
        lineage[renames[name]]=dict(original=name,source_sha256=sha(original),
            original_function_sha256=sha(before),function_sha256=sha(after),adaptation=adaptation)
    before=function(original,"ac_config");after=rename(before).replace(b"fn bc_config_v1(",b"fn bc_config_v2(")
    values={37:magic("HKVMC002"),42:2,121:752,126:8736,131:16928,136:2048,
        141:24576,146:HEAP,151:HEAP_END,156:5184}
    for serial,value in values.items():
        pattern=rb'ac_config__v'+str(serial).encode()+rb':u64 = const\(\) \{"value":[0-9]+\}'
        replacement=('ac_config__v'+str(serial)+':u64 = const() {"value":'+str(value)+'}').encode()
        assert len(re.findall(pattern,after))==1
        after=re.sub(pattern,lambda _:replacement,after)
    emitted.append(after)
    lineage["bc_config_v2"]=dict(original="ac_config",original_function_sha256=sha(before),
        function_sha256=sha(after),exact_constant_replacements={str(k):v for k,v in values.items()},
        adaptation="private names plus v2 magic/version and eight assigned configuration words")
    history=function(original,"ac_state");history=history[history.index(b"block history(hx:readbuf)"):]
    unreachable=b'block no()\n  ac_state__v186:bool = const() {"value":false}\n  ret(ac_state__v186)\n'
    assert history.endswith(unreachable+b"end\n") and history.count(unreachable)==1
    # The original no block serves checks before history; the lifted entry cannot reach it.
    history=history[:-len(unreachable+b"end\n")]+b"end\n"
    assert b" no(" not in history and b"jump no(" not in history
    history=b"fn bc_anon_history(hx:readbuf) -> (bool) effects(read,trap) entry(history)\n"+history
    history=rename(history);emitted.append(history)
    lineage["bc_anon_history"]=dict(original="ac_state",source_sha256=sha(original),
        function_sha256=sha(history),removed_unreachable_block_sha256=sha(unreachable),
        preserved_blocks=["history","initial","recent"],
        adaptation="retained entry-reachable history/initial/recent blocks with renamed private reader calls; omit original no block whose callers are outside this extracted helper")
    return b"".join(emitted),lineage

def clear_body():
    t=Text();t.function("bc_clear","buffer:mutbuf")
    size=t.op("usize","buffer.len","buffer");zero=t.c(0,"usize")
    t.line("  jump loop(buffer,"+zero+","+size+")")
    t.block("loop","root:mutbuf,index:usize,size:usize")
    ok=t.op("bool","compare.lt","index","size");t.line("  branch "+ok+" write(root,index,size) done()")
    t.block("write","root:mutbuf,index:usize,size:usize")
    t.line("  _ = buffer.store(root,index,"+t.c(0,"u8")+")")
    nxt=t.op("usize","int.add.wrap","index",t.c(1,"usize"));t.line("  jump loop(root,"+nxt+",size)")
    t.block("done");t.ret(t.c(0));t.done();return t.text()

def owner_bodies():
    result=[]
    for name,at in [("bc_owner_live",4096),("bc_owner_stage",12288)]:
        t=Text();t.function(name,"pool:readbuf,claim:readbuf,context:mutbuf",effects="read,trap")
        owner=t.borrow("readbuf","context",at,5184)
        value=t.call("u64","native_disk_init_combined_ownership","pool","claim",owner)
        t.end(owner);t.ret(value);t.done();result.append(t.text())
    t=Text();t.function("bc_config","context:readbuf",result="bool",effects="read,trap")
    old=t.call("bool","bc_config_v2","context");base=t.read("context",64)
    pool=t.op("u64","int.add.wrap",base,t.c(40960));claim=t.op("u64","int.add.wrap",base,t.c(53312))
    checks=[old,t.eq(t.read("context",128),pool),t.eq(t.read("context",144),claim)]
    end=t.op("u64","int.add.wrap",base,t.c(65600))
    checks.append(t.op("bool","compare.le",end,t.read("context",24)))
    t.ret(t.all(checks));t.done();result.append(t.text());return "".join(result)

def state_body():
    t=Text();t.function("bc_state","pool:readbuf,claim:readbuf,context:readbuf",result="bool",effects="read,trap")
    ag=t.read("context",272);hg=t.read("context",8752);be=t.read("context",768)
    al=t.read("context",304);hl=t.read("context",368);free=t.read("context",312)
    claim_free=t.read("claim",56);hm1=t.op("u64","int.sub.wrap",hg,t.c(1))
    am1=t.op("u64","int.sub.wrap",ag,t.c(1));global_epoch=t.op("u64","int.add.wrap",ag,hm1)
    live=t.op("u64","int.add.wrap",al,hl);available=t.op("u64","int.sub.wrap",claim_free,live)
    old=t.read("context",784);rounded=t.op("u64","bit.and",t.op("u64","int.add.wrap",old,t.c(4095)),t.c(MAX-4095))
    page_count=t.op("u64","int.shr.checked",t.op("u64","int.sub.wrap",rounded,t.c(HEAP)),t.c(12))
    checks=[t.field("context",256,magic("HKVMR002")),t.field("context",264,2),
        t.op("bool","compare.ge",ag,t.c(1)),t.op("bool","compare.ge",hg,t.c(1)),
        t.eq(t.read("context",8208),ag),t.eq(t.read("context",352),am1),
        t.eq(t.read("context",280),t.op("u64","bit.and",am1,t.c(1))),
        t.eq(t.read("context",288),t.read("pool",32)),t.eq(t.read("context",288),t.read("claim",32)),
        t.eq(t.read("context",296),t.read("pool",40)),t.eq(t.read("context",296),t.read("claim",40)),
        t.op("bool","compare.le",al,t.c(64)),t.op("bool","compare.le",hl,t.c(64)),
        t.op("bool","compare.le",live,claim_free),t.eq(free,available),
        t.op("bool","compare.le",ag,t.op("u64","int.sub.wrap",t.c(MAX),hm1)),
        t.eq(t.read("context",360),global_epoch),t.field("context",376,0),
        t.op("bool","compare.le",hg,be),t.field("context",776,HEAP),
        t.field("context",800,HEAP),t.field("context",808,HEAP_END),
        t.op("bool","compare.ge",old,t.c(HEAP)),t.op("bool","compare.le",old,t.c(HEAP_END)),
        t.eq(hl,page_count)]
    initial=t.op("bool","bool.and",t.eq(old,t.c(HEAP)),t.eq(hl,t.c(0)))
    checks.append(t.op("bool","bool.or",t.op("bool","compare.ne",hg,t.c(1)),initial))
    valid=t.all(checks);z=t.c(0)
    t.line("  branch "+valid+" count(context,"+al+","+hl+","+z+","+z+") no()")
    t.block("count","context:readbuf,anon_count:u64,heap_count:u64,index:u64,count:u64")
    valid=t.op("bool","compare.lt","index",t.c(64))
    t.line("  branch "+valid+" slot(context,anon_count,heap_count,index,count) counted(context,anon_count,count)")
    t.block("slot","context:readbuf,anon_count:u64,heap_count:u64,index:u64,count:u64")
    off=t.op("u64","int.mul.wrap","index",t.c(8))
    av=t.read("context",t.op("u64","int.add.wrap",off,t.c(8224)))
    hv=t.read("context",t.op("u64","int.add.wrap",off,t.c(8768)))
    is_live=t.op("bool","compare.ne",av,t.c(0))
    inc=t.op("u64","select",is_live,t.c(1),t.c(0));total=t.op("u64","int.add.wrap","count",inc)
    prefix=t.op("bool","compare.lt","index","heap_count")
    present=t.op("bool","compare.ne",hv,t.c(0));coherent=t.eq(prefix,present)
    nxt=t.op("u64","int.add.wrap","index",t.c(1))
    t.line("  branch "+coherent+" count(context,anon_count,heap_count,"+nxt+","+total+") no()")
    t.block("counted","context:readbuf,expected:u64,count:u64")
    valid=t.eq("expected","count");t.line("  branch "+valid+" history(context) no()")
    t.block("history","context:readbuf");t.ret(t.call("bool","bc_anon_history","context"))
    t.block("no");t.ret(t.c(False,"bool"));t.done();return t.text()

def attach_body():
    t=Text();t.function("native_disk_init_brk_attach","ranges:readbuf,owner:mutbuf,ceiling:u64")
    checks=[t.eq(t.op("usize","buffer.len","ranges"),t.c(32,"usize")),
        t.eq(t.op("usize","buffer.len","owner"),t.c(65600,"usize"))]
    t.line("  branch "+t.all(checks)+" validate(ranges,owner,ceiling) shape()")
    t.block("validate","ranges:readbuf,owner:mutbuf,ceiling:u64")
    valid=t.call("bool","bc_attach_validate","owner")
    t.line("  branch "+valid+" stage(ranges,owner,ceiling) bad()")
    t.block("stage","ranges:readbuf,owner:mutbuf,ceiling:u64")
    t.copy("owner",4096,12288,4640);t.clear("owner",16928,544)
    for at,value in [(16928,magic("HKVM0001")),(16936,1),(16944,1),(16952,64)]:t.write("owner",at,t.c(value))
    status=t.call("u64","bc_attach_owner","owner")
    t.line("  branch "+t.eq(status,t.c(0))+" initialize(ranges,owner,ceiling) bad()")
    t.block("initialize","ranges:readbuf,owner:mutbuf,ceiling:u64")
    dest=t.borrow("mutbuf","owner",976,64)
    status=t.call("u64","native_disk_init_brk_init","ranges",dest,"ceiling");t.end(dest)
    t.line("  branch "+t.eq(status,t.c(0))+" commit(owner) bad()")
    t.block("commit","owner:mutbuf")
    t.copy("owner",976,752,64);t.copy("owner",16928,8736,544)
    for at,value in [(8,2),*CONFIG_WORDS.items()]:t.write("owner",at,t.c(value))
    t.write("owner",264,t.c(2));t.write("owner",360,t.read("owner",272,True))
    t.write("owner",368,t.c(0));t.write("owner",376,t.c(0))
    t.write("owner",0,t.c(magic("HKVMC002")));t.write("owner",256,t.c(magic("HKVMR002")))
    t.ret(t.c(0))
    t.block("shape");t.ret(t.c(MAX-21))
    t.block("bad");t.ret(t.c(MAX-4));t.done()
    t.function("bc_attach_validate","owner:mutbuf",result="bool",effects="read,trap")
    pool=t.borrow("readbuf","owner",40960,12288);claim=t.borrow("readbuf","owner",53312,12288)
    ctx=t.borrow("readbuf","owner",0,40960)
    valid=t.call("bool","bc_config_v1",ctx);state=t.call("bool","bc_state_v1",pool,claim,ctx)
    t.end(ctx);t.end(claim);t.end(pool)
    empty_state=t.empty("owner",752,64);empty_heap=t.empty("owner",8736,544)
    ctx=t.borrow("mutbuf","owner",0,40960);table=t.call("bool","bc_live_table",ctx);t.end(ctx)
    base=t.read("owner",64,True)
    pool_address=t.op("u64","int.add.wrap",base,t.c(40960))
    claim_address=t.op("u64","int.add.wrap",base,t.c(53312))
    end=t.op("u64","int.add.wrap",base,t.c(65600))
    checks=[valid,state,empty_state,empty_heap,table,
        t.eq(t.read("owner",128,True),pool_address),t.eq(t.read("owner",144,True),claim_address),
        t.op("bool","compare.le",end,t.read("owner",24,True))]
    t.ret(t.all(checks));t.done()
    t.function("bc_attach_owner","owner:mutbuf",effects="read,trap")
    pool=t.borrow("readbuf","owner",40960,12288);claim=t.borrow("readbuf","owner",53312,12288)
    ctx=t.borrow("mutbuf","owner",0,40960);status=t.call("u64","bc_owner_stage",pool,claim,ctx)
    t.end(ctx);t.end(claim);t.end(pool);t.ret(status);t.done()
    return t.text()

def plan_finish_body():
    t=Text();t.function("bc_plan","context:mutbuf")
    requested=t.read("context",400,True)
    state=t.borrow("readbuf","context",752,64);plan=t.borrow("mutbuf","context",816,128)
    status=t.call("u64","native_disk_init_brk_plan",state,plan,requested)
    t.end(plan);t.end(state);t.ret(status);t.done()
    t.function("bc_prepare_finish","context:mutbuf",result="bool")
    t.copy("context",752,976,64)
    state=t.borrow("mutbuf","context",976,64);plan=t.borrow("readbuf","context",816,128)
    result=t.call("u64","native_disk_init_brk_finish",state,plan,t.c(0))
    t.end(plan);t.end(state);target=t.read("context",848,True)
    t.ret(t.eq(result,target));t.done()
    t.function("bc_logical_finish","context:mutbuf")
    valid=t.call("bool","bc_prepare_finish","context")
    t.line("  branch "+valid+" commit(context) refused(context)")
    t.block("commit","context:mutbuf")
    t.copy("context",976,752,64);t.ret(t.read("context",848,True))
    t.block("refused","context:mutbuf");t.ret(t.read("context",784,True));t.done()
    return t.text()

def book_body():
    t=Text();t.function("bc_heap_transition","context:mutbuf,first:u64,pages:u64,grow:bool")
    zero=t.c(0);t.line("  jump loop(context,first,pages,grow,"+zero+")")
    t.block("loop","context:mutbuf,first:u64,pages:u64,grow:bool,index:u64")
    more=t.op("bool","compare.lt","index","pages")
    t.line("  branch "+more+" value(context,first,pages,grow,index) generation(context)")
    t.block("value","context:mutbuf,first:u64,pages:u64,grow:bool,index:u64")
    zero=t.c(0)
    t.line("  branch grow allocated(context,first,pages,grow,index) store(context,first,pages,grow,index,"+zero+")")
    t.block("allocated","context:mutbuf,first:u64,pages:u64,grow:bool,index:u64")
    offset=t.op("u64","int.add.wrap",t.c(9312),t.op("u64","int.mul.wrap","index",t.c(8)))
    value=t.read("context",offset,True)
    t.line("  jump store(context,first,pages,grow,index,"+value+")")
    t.block("store","context:mutbuf,first:u64,pages:u64,grow:bool,index:u64,value:u64")
    slot=t.op("u64","int.add.wrap","first","index")
    offset=t.op("u64","int.add.wrap",t.c(16960),t.op("u64","int.mul.wrap",slot,t.c(8)))
    t.write("context",offset,"value");nxt=t.op("u64","int.add.wrap","index",t.c(1))
    t.line("  jump loop(context,first,pages,grow,"+nxt+")")
    t.block("generation","context:mutbuf")
    generation=t.op("u64","int.add.wrap",t.read("context",8752,True),t.c(1))
    t.write("context",16944,generation);t.ret(t.c(0));t.done()
    t.function("bc_change","context:mutbuf,decision:u64,first:u64,pages:u64",result="bool",effects="privilege,read,write,trap")
    grow=t.eq("decision",t.c(2))
    t.line("  branch "+grow+" allocate(context,first,pages) shrink_number(context,decision,first,pages)")
    t.block("allocate","context:mutbuf,first:u64,pages:u64")
    status=t.call("u64","bc_allocate","context","pages");valid=t.eq(status,t.c(0))
    yes=t.c(True,"bool");t.line("  branch "+valid+" book(context,first,pages,"+yes+") no()")
    t.block("shrink_number","context:mutbuf,decision:u64,first:u64,pages:u64")
    shrink=t.eq("decision",t.c(3));t.line("  branch "+shrink+" release(context,first,pages) no()")
    t.block("release","context:mutbuf,first:u64,pages:u64")
    count=t.call("u64","bc_release","context","first","pages");valid=t.eq(count,"pages")
    no=t.c(False,"bool");t.line("  branch "+valid+" book(context,first,pages,"+no+") no()")
    t.block("book","context:mutbuf,first:u64,pages:u64,grow:bool")
    t.call("u64","bc_heap_transition","context","first","pages","grow")
    t.ret(t.c(True,"bool"))
    t.block("no");t.ret(t.c(False,"bool"));t.done()
    return t.text()

def shadow_body():
    t=Text();t.function("bc_shadow","context:mutbuf")
    for source,destination,size in [(752,24576,64),(816,24640,128),(8736,24768,544),(16928,25312,544)]:
        t.copy("context",source,destination,size)
    first=t.eq(t.read("context",280,True),t.c(0))
    t.line("  branch "+first+" second(context) first(context)")
    for label,offset in [("first",32768),("second",36864)]:
        t.block(label,"context:mutbuf")
        request=t.borrow("readbuf","context",24576,1280)
        reply=t.borrow("mutbuf","context",944,32);table=t.borrow("mutbuf","context",offset,4096)
        result=t.call("u64","bc_shadow_exact",request,reply,table)
        t.end(table);t.end(reply);t.end(request);t.ret(result)
    t.done()
    t.function("bc_shadow_exact","request:readbuf,reply:mutbuf,shadow:mutbuf")
    result=t.call("u64","native_disk_init_brk_shadow","request","reply","shadow")
    t.ret(result);t.done();return t.text()

def publish_body():
    t=Text();t.function("bc_publish_packet","claim:readbuf,context:mutbuf")
    t.clear("context",2048,1536)
    base=t.read("context",64,True);active=t.eq(t.read("context",280,True),t.c(0))
    table_a=t.read("context",80,True);table_b=t.read("context",88,True)
    current=t.op("u64","select",active,table_a,table_b);candidate=t.op("u64","select",active,table_b,table_a)
    header=[t.c(magic("HKBKP001")),t.c(1),t.read("context",840,True),
        t.read("context",32,True),t.read("context",40,True),t.read("context",48,True),
        t.read("context",56,True),current,candidate,t.c(0x100000),t.read("context",24,True),
        t.c(HEAP),t.c(64),t.c(0xc01000),t.c(0x4000000),base]
    for index,value in enumerate(header):t.write("context",2048+index*8,value)
    for source,destination,size in [(752,2176,192),(8736,2368,544),(16928,2912,544)]:
        t.copy("context",source,destination,size)
    t.copy_between("claim",128,"context",3456,48);t.ret(t.c(0));t.done()
    t.function("bc_publish","context:mutbuf",effects="privilege,read,write,trap")
    first=t.eq(t.read("context",280,True),t.c(0))
    t.line("  branch "+first+" first(context) second(context)")
    for label,current,candidate in [("first",32768,36864),("second",36864,32768)]:
        t.block(label,"context:mutbuf")
        request=t.borrow("readbuf","context",2048,1536)
        active=t.borrow("mutbuf","context",current,4096)
        shadow=t.borrow("readbuf","context",candidate,4096)
        status=t.call("u64","bc_publish_exact",request,active,shadow)
        t.end(shadow);t.end(active);t.end(request);t.ret(status)
    t.done()
    t.function("bc_publish_exact","request:readbuf,current:mutbuf,candidate:readbuf",effects="privilege,read,write,trap")
    t.ret(t.call("u64","native_disk_init_anon_publish","request","current","candidate"));t.done()
    return t.text()

def commit_body():
    t=Text();t.function("bc_commit","context:mutbuf,free:u64")
    result=t.read("context",1008,True)
    end=t.read("context",864,True)
    pages=t.op("u64","int.shr.checked",t.op("u64","int.sub.wrap",end,t.c(HEAP)),t.c(12))
    epoch=t.op("u64","int.add.wrap",t.read("context",360,True),t.c(1))
    t.copy("context",12288,4096,5184);t.copy("context",976,752,64)
    t.write("context",312,"free");t.write("context",368,pages);t.write("context",360,epoch)
    t.ret(result);t.done();return t.text()

def syscall_body():
    t=Text();t.function("native_disk_init_brk_syscall","pool:readbuf,claim:readbuf,context:mutbuf",effects="privilege,read,write,trap")
    checks=[t.eq(t.op("usize","buffer.len","pool"),t.c(12288,"usize")),
        t.eq(t.op("usize","buffer.len","claim"),t.c(12288,"usize")),
        t.eq(t.op("usize","buffer.len","context"),t.c(40960,"usize"))]
    t.line("  branch "+t.all(checks)+" config(pool,claim,context) shape()")
    t.block("config","pool:readbuf,claim:readbuf,context:mutbuf")
    loan=t.borrow("readbuf","context",0,40960);valid=t.call("bool","bc_config",loan);t.end(loan)
    t.line("  branch "+valid+" owner(pool,claim,context) bad()")
    t.block("owner","pool:readbuf,claim:readbuf,context:mutbuf")
    status=t.call("u64","bc_owner_live","pool","claim","context")
    t.line("  branch "+t.eq(status,t.c(0))+" state(pool,claim,context) bad()")
    t.block("state","pool:readbuf,claim:readbuf,context:mutbuf")
    loan=t.borrow("readbuf","context",0,40960);valid=t.call("bool","bc_state","pool","claim",loan);t.end(loan)
    t.line("  branch "+valid+" table(pool,claim,context) bad()")
    t.block("table","pool:readbuf,claim:readbuf,context:mutbuf")
    valid=t.call("bool","bc_live_table","context")
    t.line("  branch "+valid+" number(pool,claim,context) bad()")
    t.block("number","pool:readbuf,claim:readbuf,context:mutbuf")
    request=t.all([t.field("context",384,0,True),t.field("context",392,12,True)])
    t.line("  branch "+request+" plan(pool,claim,context) unsupported()")
    t.block("plan","pool:readbuf,claim:readbuf,context:mutbuf")
    status=t.call("u64","bc_plan","context")
    t.line("  branch "+t.eq(status,t.c(0))+" choose(pool,claim,context) bad()")
    t.block("choose","pool:readbuf,claim:readbuf,context:mutbuf")
    empty=t.eq(t.read("context",888,True),t.c(0))
    t.line("  branch "+empty+" logical(context) physical(pool,claim,context)")
    t.block("logical","context:mutbuf");t.ret(t.call("u64","bc_logical_finish","context"))
    t.block("physical","pool:readbuf,claim:readbuf,context:mutbuf")
    t.ret(t.call("u64","bc_transact","pool","claim","context"))
    t.block("shape");t.ret(t.c(MAX-21))
    t.block("bad");t.ret(t.c(MAX-4))
    t.block("unsupported");t.ret(t.c(MAX-37));t.done();return t.text()

def transaction_body():
    # Provider admission is reached after phase-local temporary SSA frames have
    # returned. The original 64 KiB and reserve policy are unchanged.
    t=Text();t.function("bc_transact","pool:readbuf,claim:readbuf,context:mutbuf",effects="privilege,read,write,trap")
    ready=t.call("bool","bc_prepare_stage","context")
    t.line("  branch "+ready+" change(pool,claim,context) refused(context)")
    t.block("change","pool:readbuf,claim:readbuf,context:mutbuf")
    changed=t.call("bool","bc_apply_change","context")
    t.line("  branch "+changed+" owner(pool,claim,context) refused(context)")
    t.block("owner","pool:readbuf,claim:readbuf,context:mutbuf")
    status=t.call("u64","bc_owner_stage","pool","claim","context")
    t.line("  branch "+t.eq(status,t.c(0))+" finish(claim,context) refused(context)")
    t.block("finish","claim:readbuf,context:mutbuf")
    ready=t.call("bool","bc_finish_stage","context")
    t.line("  branch "+ready+" publish(claim,context) refused(context)")
    t.block("publish","claim:readbuf,context:mutbuf")
    t.call("u64","bc_publish_packet","claim","context")
    actual=t.call("u64","bc_publish","context")
    t.line("  branch "+t.eq(actual,t.c(0))+" commit(context) refused(context)")
    t.block("commit","context:mutbuf")
    # The successful final count is preserved in allocator_reply. Neither the
    # publisher's read roots nor its active-table mutbuf can alias that reply.
    free=t.read("context",520,True)
    t.ret(t.call("u64","bc_commit","context",free))
    t.block("refused","context:mutbuf");t.ret(t.read("context",784,True));t.done()

    t.function("bc_prepare_stage","context:mutbuf",result="bool")
    global_epoch=t.read("context",360,True);heap_epoch=t.read("context",8752,True)
    safe=t.all([t.op("bool","compare.lt",global_epoch,t.c(MAX)),
        t.op("bool","compare.lt",heap_epoch,t.c(MAX))])
    t.line("  branch "+safe+" geometry(context) refused()")
    t.block("geometry","context:mutbuf")
    decision=t.read("context",840,True);start=t.read("context",872,True)
    first=t.op("u64","int.shr.checked",t.op("u64","int.sub.wrap",start,t.c(HEAP)),t.c(12))
    pages=t.read("context",888,True);free=t.read("context",312,True)
    grow=t.eq(decision,t.c(2));shrink=t.eq(decision,t.c(3))
    checks=[t.op("bool","bool.or",grow,shrink),t.op("bool","compare.ge",start,t.c(HEAP)),
        t.eq(t.op("u64","bit.and",start,t.c(4095)),t.c(0)),
        t.op("bool","compare.ge",pages,t.c(1)),t.op("bool","compare.le",pages,t.c(64)),
        t.op("bool","compare.lt",first,t.c(64)),
        t.op("bool","compare.le",t.op("u64","int.add.wrap",first,pages),t.c(64)),
        t.op("bool","bool.or",t.op("bool","bool.not",grow),t.op("bool","compare.ge",free,pages))]
    t.line("  branch "+t.all(checks)+" staged(context,"+decision+","+first+","+pages+","+free+") refused()")
    t.block("staged","context:mutbuf,decision:u64,first:u64,pages:u64,free:u64")
    t.copy("context",4096,12288,5184)
    counted=t.call("u64","bc_count","context")
    t.ret(t.eq(counted,"free"))
    t.block("refused");t.ret(t.c(False,"bool"));t.done()

    t.function("bc_apply_change","context:mutbuf",result="bool",effects="privilege,read,write,trap")
    decision=t.read("context",840,True);start=t.read("context",872,True)
    first=t.op("u64","int.shr.checked",t.op("u64","int.sub.wrap",start,t.c(HEAP)),t.c(12))
    pages=t.read("context",888,True)
    t.ret(t.call("bool","bc_change","context",decision,first,pages));t.done()

    t.function("bc_finish_stage","context:mutbuf",result="bool")
    decision=t.read("context",840,True);pages=t.read("context",888,True);free=t.read("context",312,True)
    grow=t.eq(decision,t.c(2))
    expected=t.op("u64","select",grow,t.op("u64","int.sub.wrap",free,pages),
        t.op("u64","int.add.wrap",free,pages))
    actual=t.call("u64","bc_count","context")
    t.line("  branch "+t.eq(actual,expected)+" finish(context) refused()")
    t.block("finish","context:mutbuf")
    valid=t.call("bool","bc_prepare_finish","context")
    t.line("  branch "+valid+" shadow(context) refused()")
    t.block("shadow","context:mutbuf")
    result=t.call("u64","bc_shadow","context")
    start=t.read("context",872,True)
    first=t.op("u64","int.shr.checked",t.op("u64","int.sub.wrap",start,t.c(HEAP)),t.c(12))
    checks=[t.eq(result,t.c(0)),t.field("context",944,0,True),
        t.eq(t.read("context",952,True),t.read("context",848,True)),
        t.eq(t.read("context",960,True),first),t.eq(t.read("context",968,True),t.read("context",888,True))]
    t.ret(t.all(checks))
    t.block("refused");t.ret(t.c(False,"bool"));t.done();return t.text()

def compose():
    shared=SHARED.read_bytes()
    assert sha(shared)=="da5ca5224f70c3230b9d625ac7b54bd3d3620603ac211ceb1e8a82476b74460a"
    shared_contract=json.loads(shared)
    assert shared_contract["configuration"]["new_words"]=={str(k):v for k,v in CONFIG_WORDS.items()}
    retained,lineage=retained_functions()
    header="hia-asm.v1 "+PROFILE+" selfhost_elf\nexports("+",".join(EXPORTS)+")\n"
    for name,(parameters,result,effects) in IMPORTS.items():
        header+="import "+name+"("+",".join(parameters)+") -> ("+result+") effects("+",".join(effects)+")\n"
    authored="".join((attach_body(),syscall_body(),clear_body(),owner_bodies(),state_body(),
        plan_finish_body(),book_body(),shadow_body(),publish_body(),commit_body(),transaction_body()))
    raw=header.encode()+authored.encode()+retained
    names=re.findall(rb"^fn ([A-Za-z_0-9]+)\(",raw,re.M)
    assert len(names)==len(set(names))
    calls=re.findall(rb'"function":"([A-Za-z_0-9]+)"',raw)
    assert set(calls)<=set(names)|{name.encode() for name in IMPORTS}
    counts={name:calls.count(name.encode()) for name in IMPORTS}
    assert counts=={name:(2 if name=="native_disk_init_combined_ownership" else 1) for name in IMPORTS}
    assert sum(counts.values())==9
    assert all(token not in raw for token in (b"x86.",b"buffer.address",b"borrow.address",b"ptr.from"))
    transaction=function(raw,"bc_transact")
    assert transaction.index(b'"function":"bc_finish_stage"')<transaction.index(b'"function":"bc_publish"')<transaction.index(b'"function":"bc_commit"')
    final_stage=function(raw,"bc_finish_stage")
    assert final_stage.index(b'"function":"bc_prepare_finish"')<final_stage.index(b'"function":"bc_shadow"')
    commit=function(raw,"bc_commit")
    assert set(re.findall(rb'"function":"([^"]+)"',commit))<={b"bc_work_read",b"bc_write",b"bc_copy"}
    parameters={"readbuf":6,"mutbuf":7,"u64":1,"u32":3}
    masks={"read":2,"write":4,"trap":8,"privilege":16}
    def records(group,kind):
        result={}
        for name,(args,return_type,effects) in group.items():
            result[name]=dict(parameters=[parameters[x] for x in args],result=parameters[return_type],
                effects=sum(masks[x] for x in effects),register_words=sum(2 if x.endswith("buf") else 1 for x in args),
                kind=kind,call_sites=counts.get(name,0))
        return result
    contract=dict(
        schema="heptakernel.disk-init-brk-coordinator-abi.v1",
        source=str(SOURCE.relative_to(ROOT)),source_sha256=sha(raw),profile=PROFILE,
        baseline_commit=BASE_COMMIT,
        exports={name:dict(parameters=p,result=r,effects=e) for name,(p,r,e) in EXPORTS.items()},
        imports={name:dict(parameters=p,result=r,effects=e) for name,(p,r,e) in IMPORTS.items()},
        metadata=dict(section=".hia.vabi",magic="HIAVMW01",contract=3,record_bytes=320,records=10,
            external_calls=9,imports=records(IMPORTS,1),exports=records(EXPORTS,2)),
        roots=dict(attach=[32,65600],syscall=[12288,12288,40960],attach_scalar="resource_byte_ceiling:u64",
            owner_pool_offset=40960,owner_paging_header_offset=53248,owner_claim_offset=53312,
            all_external_roots_resident_stable_disjoint=True),
        configuration=dict(bytes=256,magic_ascii="HKVMC002",version=2,
            new_words={str(k):v for k,v in CONFIG_WORDS.items()},legacy_geometry_preserved=True,
            pool_and_claim_exact_owner_offsets_required=True,complete_owner_inside_kernel_interval=True),
        publication=dict(bytes=128,offset=256,magic_ascii="HKVMR002",version=2,
            anonymous_generation=272,anonymous_active=280,anonymous_live_pages=304,total_free_pages=312,
            anonymous_transitions=352,global_mapping_epoch=360,heap_live_pages=368,reserved_zero=376,
            mapping_epoch_equation="anonymous_generation + heap_generation - 1",
            mapping_epoch_no_wrap=True,heap_generation_not_greater_than_byte_epoch=True,
            preserved_by_heap_commit=[272,280,304,320,328,336,344,352]),
        context=dict(bytes=40960,alignment=4096,
            regions=dict(request=[384,64],allocator_request=[480,32],allocator_reply=[512,24],
                zero_request=[672,64],brk_state=[752,64],brk_plan=[816,128],shadow_reply=[944,32],
                private_finished_state=[976,64],heap_publish_request=[2048,1536],
                official_metadata=[4096,4096],official_anonymous_book=[8192,544],official_heap_book=[8736,544],
                allocated_frame_scratch=[9312,512],staged_metadata=[12288,4096],
                staged_anonymous_book=[16384,544],staged_heap_book=[16928,544],
                previous_metadata=[20480,4096],shadow_request=[24576,1280],
                table_a=[32768,4096],table_b=[36864,4096]),
            combined_live=[4096,5184],combined_stage=[12288,5184],
            normalized_request_words=dict(operation=384,number=392,requested=400),
            exact_operation=0,exact_number=12,remaining_request_words_ignored=True),
        heap=dict(window=[HEAP,HEAP_END],pages=64,book_bytes=544,physical_interval=[0xc01000,0x4000000],
            initial_break_from_exact_original_loader_ranges=True,contiguous_owned_prefix_required=True,
            byte_ceiling_precedes_page_rounding=True,inactive_anonymous_table_is_private_candidate=True,
            active_anonymous_table_unchanged=True,initial_pt0_never_replaced=True),
        attach=dict(from_configuration="HKVMC001",from_publication="HKVMR001",
            requires_unused_heap_state_and_book=True,existing_anon_history_and_ownership_preserved=True,
            exact_combined_owner_check_before_initialization=True,
            initialized_state_and_empty_heap_book_staged_before_official_changes=True,
            same_context_reentry_refused=True,no_physical_calls=True),
        transaction=dict(
            order=["exact_roots","v2_configuration","complete_live_combined_owner","publication_state",
                "active_anonymous_table","exact_syscall_request","original_plan",
                "mapping_epoch_admission","private_full_owner_copy","original_pmm_count",
                "original_allocation_and_physical_zero_or_release","exact_staged_heap_transition",
                "complete_staged_combined_owner","original_final_pmm_count",
                "private_original_finish","original_heap_shadow","exact_shadow_reply",
                "actual_original_heap_publication","infallible_official_owner_and_state_copy"],
            private_finish_scalar_is_not_a_physical_receipt=True,
            commit_requires_actual_publisher_return_zero=True,
            no_fallible_external_calls_after_first_hardware_publication=True,
            backend_failure_returns_old_break=True,backend_failure_preserves_official_owner_and_break=True,
            free_frame_contents_may_be_cleared_before_an_early_refusal=True,
            staged_metadata_does_not_release_official_frames=True,
            byte_only_changes_do_not_call_physical_providers=True,
            mapping_changes_refused_before_provider_effects_at_maximum_mapping_epoch=True,
            exclusive_nonreentrant_single_cpu_ownership_required=True,interrupts_must_be_clear=True),
        source_lineage=lineage,source_functions=[x.decode() for x in names],
        unchanged_dependencies=dict(
            shared_contract=dict(path=str(SHARED.relative_to(ROOT)),sha256=sha(shared)),
            anonymous_coordinator=dict(path=str(LEGACY.relative_to(ROOT)),sha256=sha(LEGACY.read_bytes())),
            heap_publisher_source_sha256="b49b0163655f3036fc56918a4242af0a93dedef3b537311af331974d3c88d0d2",
            heap_publisher_abi_sha256="8b816693a8ff1af5900d90344961abb6769c12d827143c215c9728da6f512926",
            physical_zero=dict(path="src/disk_init_arena_anon_zero.hepta",
                sha256=sha((ROOT/"src/disk_init_arena_anon_zero.hepta").read_bytes()),
                legacy_compiler_fixture_path="src/disk_init_anon_zero.hepta",
                legacy_compiler_fixture_sha256=sha((ROOT/"src/disk_init_anon_zero.hepta").read_bytes()),
                existing_arena_source_selected_without_changes=True)),
        results=dict(shape_error_u64=str(MAX-21),integrity_error_u64=str(MAX-4),
            unsupported_request_u64=str(MAX-37),backend_result_bits=64,normal_result="requested or old break"),
        scope=dict(native_compilation_qualified=False,physical_commit_qualified=False,guest_executions=0,
            host_privileged_calls=0,default_syscall_12_route=False,all_anonymous_consumers_v2=False,
            usercopy_v2=False,complete_runtime_stack_qualified=False,full_linux_acceptance="HOLD"))
    return raw,contract

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check",action="store_true")
    args=parser.parse_args()
    source,contract=compose()
    abi=(json.dumps(contract,indent=2,sort_keys=True)+"\n").encode()
    if args.check:
        assert SOURCE.read_bytes()==source
        assert ABI.read_bytes()==abi
    else:
        SOURCE.parent.mkdir(parents=True,exist_ok=True)
        ABI.parent.mkdir(parents=True,exist_ok=True)
        SOURCE.write_bytes(source);ABI.write_bytes(abi)
    print(json.dumps(dict(status="SOURCE_REPRODUCED",source_sha256=sha(source),source_bytes=len(source),
        abi_sha256=sha(abi),functions=len(contract["source_functions"]),external_calls=9,records=10,
        native_compilations=0,guest_executions=0,physical_commits=0),sort_keys=True))
if __name__=="__main__":main()
