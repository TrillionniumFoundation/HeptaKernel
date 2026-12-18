#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Build and independently observe the isolated physical HIA brk guest.

The input plan contains requests and user operations only. The expectation
model never reads a native return or a guest buffer. This is an eight-object
component qualification, not the default disk-init runtime or Linux coverage.
"""
from __future__ import annotations
import hashlib,importlib,json,shutil,struct,subprocess,sys,time
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit("brk guest qualification requires assertions")
ROOT=Path(__file__).resolve().parents[1]
ASM=ROOT/"tests/fixtures/guest_brk_coordinator.S"
SCHEMA="heptakernel.brk-coordinator-guest-build.v1"
OBSERVATION_SCHEMA="heptakernel.brk-coordinator-guest-observation.v1"
PAGE=4096;MASK=(1<<64)-1;NX=1<<63
PAGING_BASE=0x200000;PAGING_BYTES=24576
OWNER_BASE=0x280000;OWNER_BYTES=65600;CONTEXT_BYTES=40960
POOL_OFFSET=40960;CLAIM_OFFSET=53312
KERNEL_STACK_BASE=0x300000;KERNEL_STACK_BYTES=65536
FAULT_STACK_BASE=0x312000;FAULT_STACK_BYTES=4096
POOL_BASE=0xc01000;POOL_PAGES=32;POOL_BYTES=PAGE*POOL_PAGES
USER_CODE=0x40000000;USER_STACK_TOP=0x40003000;USER_DATA=0x40004000
HEAP=0x40008000;HEAP_CEILING=0x40048000;ANON=0x40200000
PRIVATE_DONE=0x7fff0001
PAYLOAD_BYTES=OWNER_BYTES+PAGING_BYTES+POOL_BYTES+KERNEL_STACK_BYTES+FAULT_STACK_BYTES
RECORD_BYTES=128+PAYLOAD_BYTES
LAYOUT={name:globals()[name] for name in (
    "PAGING_BASE","PAGING_BYTES","OWNER_BASE","OWNER_BYTES","CONTEXT_BYTES",
    "POOL_OFFSET","CLAIM_OFFSET","KERNEL_STACK_BASE","KERNEL_STACK_BYTES",
    "FAULT_STACK_BASE","FAULT_STACK_BYTES","POOL_BASE","POOL_BYTES","USER_CODE",
    "USER_STACK_TOP","USER_DATA","HEAP_CEILING","PRIVATE_DONE")}
LAYOUT.update(KERNEL_STACK_TOP=KERNEL_STACK_BASE+KERNEL_STACK_BYTES,
              FAULT_STACK_TOP=FAULT_STACK_BASE+FAULT_STACK_BYTES)
LINKER='''OUTPUT_FORMAT(elf64-x86-64)
ENTRY(_start)
SECTIONS {
 . = 0x100000;
 .multiboot : { *(.multiboot) }
 .boot ALIGN(16) : { *(.boot) }
 .text ALIGN(16) : SUBALIGN(1) { *(.text) }
 .hia.abi ALIGN(8) : SUBALIGN(1) { *(.hia.abi) }
 .hia.vabi ALIGN(8) : SUBALIGN(1) { *(.hia.vabi) }
 .bootdata ALIGN(16) : { *(.bootdata) }
 .user ALIGN(16) : { *(.user) }
 .userplan ALIGN(8) : { *(.userplan) }
 ASSERT(. <= 0x200000, "code exceeds fixed identity mapping reservation")
 .paging 0x200000 (NOLOAD) : { *(.paging) }
 .owner 0x280000 : { *(.owner) }
 .kernel_stack 0x300000 (NOLOAD) : { *(.kernel_stack) }
 .fault_stack 0x312000 (NOLOAD) : { *(.fault_stack) }
 /DISCARD/ : { *(.note.GNU-stack) *(.comment) }
}
'''

def sha(raw):return hashlib.sha256(raw).hexdigest()
def identity(path):
    path=Path(path).resolve();raw=path.read_bytes()
    return dict(path=str(path),bytes=len(raw),sha256=sha(raw))
def save(path,value):Path(path).write_text(json.dumps(value,indent=2,sort_keys=True)+"\n")
def u64(raw,at):return struct.unpack_from("<Q",raw,at)[0]
def put64(raw,at,value):struct.pack_into("<Q",raw,at,value)
def bytes_equal(observed,expected,label):
    if observed!=expected:
        at=next((i for i,(a,b) in enumerate(zip(observed,expected)) if a!=b),min(len(observed),len(expected)))
        raise AssertionError(dict(part=label,first_difference=at,observed_bytes=len(observed),
            expected_bytes=len(expected),observed_sha256=sha(observed),expected_sha256=sha(expected),
            observed_slice=observed[max(0,at-8):at+24].hex(),expected_slice=expected[max(0,at-8):at+24].hex()))

def load(native_report):
    native_report=Path(native_report).resolve();raw=json.loads(native_report.read_bytes())
    origin=Path(raw["binding"]["source"]["path"]).resolve().parents[1]
    sys.path[:0]=[str(origin/"tools"),str(origin/"tests")]
    native=importlib.import_module("disk_init_brk_coordinator_build_support")
    reference=importlib.import_module("disk_init_brk_coordinator_reference")
    assert Path(native.__file__).resolve()==origin/"tests/disk_init_brk_coordinator_build_support.py"
    assert Path(reference.__file__).resolve()==origin/"tests/disk_init_brk_coordinator_reference.py"
    built=native.verify_saved(native_report)
    assert (built["native_object_count"],built["caller_abi_records"],built["caller_external_relocations"])==(8,10,9)
    return native,reference,built

def source_paths(native,reference):
    return sorted({Path(__file__).resolve(),ASM,ROOT/"tests/test_guest_brk_coordinator_qemu.py",
                   *native.source_paths(),*reference.source_paths()})

def plans():
    brk=lambda value:(0,value,0,0)
    write=lambda address,value:(1,address,value,PAGE)
    read=lambda address:(2,address,PAGE,0)
    probe=lambda address:(3,address,0,0)
    cold=[brk(0),brk(HEAP+1),read(HEAP),brk(0),write(HEAP,0x5a),brk(0),
        brk(HEAP+127),brk(HEAP+PAGE+1),read(HEAP+PAGE),brk(0),write(HEAP+PAGE,0xa7),
        brk(HEAP+2*PAGE+17),write(HEAP+2*PAGE,0x3c),brk(0),brk(HEAP+PAGE),probe(HEAP+PAGE),
        brk(HEAP+PAGE+1),read(HEAP+PAGE),brk(0),brk(HEAP-1),brk(HEAP_CEILING+1),
        brk(HEAP_CEILING),brk(0),brk(HEAP),probe(HEAP),brk(HEAP+1),read(HEAP),
        brk(0),brk(HEAP+4095),brk(HEAP+4096),brk(0)]
    retained=[read(ANON+2*PAGE),brk(0),write(ANON,0x66),brk(0),*cold,read(ANON),brk(0)]
    result={"cold":cold,"retained-anon":retained}
    assert [len(result[n]) for n in result]==[31,37]
    assert all(len(rows)<=41 and sum(row[0]==3 for row in rows)==2 for rows in result.values())
    assert [sum(row[0]==0 for row in result[n]) for n in result]==[22,25]
    return result

def encoded_plan(rows):
    assert 1<=len(rows)<=41
    for kind,a,b,c in rows:
        assert kind in (0,1,2,3) and all(type(v) is int and 0<=v<=MASK for v in (kind,a,b,c))
        if kind==0:assert b==c==0
        elif kind==1:assert 0<=b<=255 and 1<=c<=PAGE
        elif kind==2:assert 1<=b<=PAGE and c==0
        else:assert b==c==0
    raw=b"BRKPLN01"+struct.pack("<7Q",len(rows),0,0,0,0,0,0)
    raw+=b"".join(struct.pack("<4Q",*row) for row in rows)
    assert len(raw)<=PAGE
    return raw

def fixture(reference,variant):
    assert variant in plans()
    if variant=="cold":return reference.original_fixture(pool_pages=POOL_PAGES)
    available=sorted(reference.original_fixture(pool_pages=POOL_PAGES)["fixture"]["available"])
    return reference.original_fixture(pool_pages=POOL_PAGES,anonymous_generation=2,
        anonymous_slots=(available[-1],0,available[-2]))

def run_command(output,name,argv,*,pass_fds=(),timeout=60):
    argv=list(map(str,argv));started=time.time_ns()
    with (output/(name+".stdout")).open("wb") as out,(output/(name+".stderr")).open("wb") as err:
        result=subprocess.run(argv,cwd=output,stdout=out,stderr=err,pass_fds=pass_fds,timeout=timeout)
    row=dict(name=name,argv=argv,returncode=result.returncode,started_ns=started,ended_ns=time.time_ns(),
        stdout=identity(output/(name+".stdout")),stderr=identity(output/(name+".stderr")))
    save(output/(name+".command.json"),row)
    assert result.returncode==0,(name,result.returncode,(output/(name+".stderr")).read_text(errors="replace"))
    return row

def elf32(raw):
    assert raw[:7]==b"\x7fELF\x01\x01\x01"
    assert struct.unpack_from("<HH",raw,16)==(2,3)
    shoff=struct.unpack_from("<I",raw,32)[0];stride,count,names=struct.unpack_from("<HHH",raw,46)
    assert stride==40 and shoff+stride*count<=len(raw)
    rows=[struct.unpack_from("<10I",raw,shoff+i*stride) for i in range(count)]
    strings=raw[rows[names][4]:rows[names][4]+rows[names][5]];sections={}
    for i,row in enumerate(rows):
        name=strings[row[0]:].split(b"\0",1)[0].decode()
        sections[name]=dict(index=i,type=row[1],flags=row[2],address=row[3],offset=row[4],size=row[5],
            link=row[6],info=row[7],alignment=row[8],stride=row[9],
            data=b"" if row[1]==8 else raw[row[4]:row[4]+row[5]])
    symbols={};table=sections[".symtab"];srow=rows[table["link"]]
    strings=raw[srow[4]:srow[4]+srow[5]]
    assert table["stride"]==16
    for at in range(0,table["size"],16):
        name,value,size,info,other,index=struct.unpack_from("<IIIBBH",table["data"],at)
        name=strings[name:].split(b"\0",1)[0].decode()
        if name:symbols[name]=dict(value=value,size=size,info=info,other=other,section=index)
    return dict(sections=sections,symbols=symbols,entry=struct.unpack_from("<I",raw,24)[0])

def loader_projection(native,path64,path32):
    a,b=Path(path64).read_bytes(),Path(path32).read_bytes()
    assert a[:7]==b"\x7fELF\x02\x01\x01" and struct.unpack_from("<HH",a,16)==(2,62)
    x,y=native.elf(a),elf32(b)
    assert y["entry"]==struct.unpack_from("<Q",a,24)[0]==x["symbols"]["_start"]["value"]
    left={k:v for k,v in x["sections"].items() if v["flags"]&2}
    right={k:v for k,v in y["sections"].items() if v["flags"]&2}
    assert set(left)==set(right)
    rows={}
    for name,row in left.items():
        other=right[name]
        assert all(row[k]==other[k] for k in ("type","flags","address","size","alignment")),name
        if row["type"]!=8:bytes_equal(other["data"],row["data"],"ELF32:"+name)
        rows[name]={k:row[k] for k in ("type","flags","address","size","alignment")}
        rows[name]["sha256"]=sha(b"" if row["type"]==8 else row["data"])
    metadata={}
    for name in (".hia.abi",".hia.vabi"):
        row=x["sections"][name];other=y["sections"][name]
        assert row["type"]==other["type"]==1 and row["flags"]==other["flags"]==0
        assert all(row[k]==other[k] for k in ("address","size","alignment"))
        bytes_equal(other["data"],row["data"],"nonallocated-metadata:"+name)
        metadata[name]=dict(address=row["address"],bytes=row["size"],sha256=sha(row["data"]))
    for name,row in x["symbols"].items():
        assert name in y["symbols"] and all(row[k]==y["symbols"][name][k] for k in ("value","size","info","other")),name
    # Every allocated byte must actually lie in a loadable program segment.
    for raw,klass,image in ((a,64,x),(b,32,y)):
        if klass==64:
            off=struct.unpack_from("<Q",raw,32)[0];stride,count=struct.unpack_from("<HH",raw,54)
            assert stride==56
            segments=[struct.unpack_from("<II6Q",raw,off+i*stride) for i in range(count)]
            loads=[(p[2],p[3],p[4],p[5],p[6]) for p in segments if p[0]==1]
        else:
            off=struct.unpack_from("<I",raw,28)[0];stride,count=struct.unpack_from("<HH",raw,42)
            assert stride==32
            segments=[struct.unpack_from("<8I",raw,off+i*stride) for i in range(count)]
            loads=[(p[1],p[2],p[3],p[4],p[5]) for p in segments if p[0]==1]
        for section in image["sections"].values():
            if not section["flags"]&2 or not section["size"]:continue
            matches=[p for p in loads if p[1]<=section["address"] and section["address"]+section["size"]<=p[1]+p[4]]
            assert len(matches)==1 and matches[0][1]==matches[0][2]
            p=matches[0]
            if section["type"]!=8:
                at=p[0]+section["address"]-p[1]
                assert at==section["offset"] and at+section["size"]<=p[0]+p[3]
                bytes_equal(raw[at:at+section["size"]],section["data"],"loaded-section")
    return dict(elf64=identity(path64),elf32=identity(path32),entry=y["entry"],sections=rows,nonallocated_metadata=metadata,
        all_allocated_bytes_and_addresses_identical=True,all_allocated_sections_bound_to_load_segments=True)

def architecture_binding(native,object_path,linked_path):
    raw=Path(object_path).read_bytes();original=native.elf(raw);final=native.elf(Path(linked_path).read_bytes())
    assert not any(r["info"]==18 for r in original["symbols"].values())
    assert not any(n.startswith(".hia.") for n in original["sections"])
    allowed={".multiboot",".boot",".bootdata",".user",".userplan",".owner",".paging",".kernel_stack",".fault_stack"}
    sections={n:r for n,r in original["sections"].items() if r["flags"]&2 and r["size"]}
    assert set(sections)==allowed
    by_index={r["index"]:n for n,r in original["sections"].items()}
    result={}
    for name,row in sections.items():
        target=final["sections"][name]
        assert target["size"]==row["size"] and target["type"]==row["type"] and target["flags"]==row["flags"]
        changes=[]
        if row["type"]!=8:
            expected=bytearray(row["data"])
            rela=original["sections"].get(".rela"+name,dict(data=b"",size=0))
            for at in range(0,rela["size"],24):
                offset,info,addend=struct.unpack_from("<QQq",rela["data"],at)
                sym=original["records"][info>>32];kind=info&0xffffffff
                if sym["section"]==0:
                    assert sym["name"] in ("native_disk_init_brk_attach","native_disk_init_brk_syscall")
                    value=final["symbols"][sym["name"]]["value"]
                elif sym["section"]==0xfff1:value=sym["value"]
                else:value=final["sections"][by_index[sym["section"]]]["address"]+sym["value"]
                if kind in (2,4):
                    value+=addend-(target["address"]+offset);assert -(1<<31)<=value<(1<<31)
                    code=struct.pack("<i",value)
                elif kind==1:code=struct.pack("<Q",value+addend)
                elif kind==10:
                    value+=addend;assert 0<=value<(1<<32);code=struct.pack("<I",value)
                elif kind==11:
                    value+=addend;assert -(1<<31)<=value<(1<<31);code=struct.pack("<i",value)
                else:raise AssertionError(("unsupported architecture relocation",kind,name))
                assert offset+len(code)<=len(expected)
                expected[offset:offset+len(code)]=code
                changes.append(dict(offset=offset,kind=kind,symbol=sym["name"],addend=addend,value=value))
            bytes_equal(target["data"],bytes(expected),"architecture:"+name)
        result[name]=dict(address=target["address"],bytes=target["size"],type=target["type"],
            sha256=sha(b"" if target["type"]==8 else target["data"]),relocations=changes)
    assert set(n for n,r in final["sections"].items() if r["flags"]&2 and r["size"])==allowed|{".text"}
    assert {n for n in final["sections"] if n.startswith(".hia.")}=={".hia.abi",".hia.vabi"}
    assert all(final["sections"][n]["type"]==1 and final["sections"][n]["flags"]==0 for n in (".hia.abi",".hia.vabi"))
    return dict(object=identity(object_path),all_architecture_sections=result,
        only_declared_architecture_relocations_changed=True,architecture_has_no_HIA_policy_exports=True)

def full_stack(native,linked):
    parsed=native.elf(Path(linked).read_bytes());symbols={n:r["value"] for n,r in parsed["symbols"].items()}
    text=parsed["sections"][".text"];boot=parsed["sections"][".boot"]
    decoder=Path(shutil.which("objdump")).resolve();before=identity(decoder)
    instructions=native.stack.decode(text["data"],text["address"],decoder)
    lo,hi=symbols["invoke_attach"],symbols["emit_blob_end"]
    instructions.update(native.stack.decode(boot["data"][lo-boot["address"]:hi-boot["address"]],lo,decoder))
    analyzer=native.stack.Analyzer(instructions,[(text["address"],text["address"]+text["size"]),(lo,hi)],symbols,-1,KERNEL_STACK_BYTES)
    measured={name:analyzer.function(symbols[name]) for name in ("invoke_attach","invoke_brk","emit_record")}
    assert measured["emit_record"]["bytes"]+8==32
    for wrapper,target,call_site,return_site in (("invoke_attach","native_disk_init_brk_attach","attach_native_call","attach_native_return"),
        ("invoke_brk","native_disk_init_brk_syscall","brk_native_call","brk_native_return")):
        calls=measured[wrapper]["calls"]
        assert len(calls)==1 and calls[0]["address"]==symbols[call_site] and calls[0]["target"]==symbols[target]
        assert calls[0]["caller_debt"]==8 and instructions[symbols[call_site]].following==symbols[return_site]
    # The real syscall bridge saves user registers in fixed memory, resets RSP
    # to this stack, and calls exactly the coordinator wrapper and observer.
    bridge=[x for at,x in sorted(instructions.items()) if symbols["syscall_entry"]<=at<symbols["syscall_entry_end"]]
    calls=[x for x in bridge if x.operation=="call"]
    assert [native.stack.direct_target(x) for x in calls]==[symbols["invoke_brk"],symbols["emit_record"]]
    assert calls[0].address==symbols["syscall_native_dispatch"] and calls[0].following==symbols["syscall_native_done"]
    assert not any(x.operation in ("push","pop","leave","enter") for x in bridge)
    rsp=[x for x in bridge if x.operands.split(",",1)[0]=="rsp"]
    assert len(rsp)==2 and rsp[0].operation=="mov" and rsp[0].operands=="rsp,0x310000"
    assert rsp[1].operation=="mov" and rsp[1].operands.startswith("rsp,QWORD PTR [rip+")
    assert bridge[-1].raw==bytes.fromhex("480f07") and bridge[-1].operation=="sysretq"
    assert [native.stack.direct_target(x) for x in bridge if x.operation in native.stack.CONDITIONAL]==[symbols["guest_done"]]
    # Fault entry is the real x86 IST frame, followed by ten exact saved GPRs.
    fault=[x for at,x in sorted(instructions.items()) if symbols["page_fault_handler"]<=at<symbols["page_fault_return"]]
    pushes=[x.operands for x in fault if x.operation=="push"]
    pops=[x.operands for x in fault if x.operation=="pop"]
    assert pushes==["rbp","rax","rcx","rdx","rsi","rdi","r8","r9","r10","r11"]
    assert pops==list(reversed(pushes))
    assert [native.stack.direct_target(x) for x in fault if x.operation=="call"]==[symbols["emit_record"]]
    assert [x.operands for x in fault if x.operation=="add" and x.operands.startswith("rsp,")]==["rsp,0x8"]
    fault_bytes=48+8*len(pushes)+8+measured["emit_record"]["bytes"]
    assert fault_bytes==160 and fault_bytes<FAULT_STACK_BYTES
    policy=native.stack.load_policy();maximum=max(v["bytes"]+8 for v in measured.values())
    required=maximum*policy["minimum_capacity_multiple"]+policy["additional_reserve_bytes"]
    assert required<=KERNEL_STACK_BYTES and identity(decoder)==before
    return dict(elf=identity(linked),decoder=before,checker=identity(Path(native.stack.__file__)),
        policy=identity(native.stack.POLICY),measured_entries=measured,maximum_with_entry_return_bytes=maximum,
        required_stack_bytes=required,fixed_stack_bytes=KERNEL_STACK_BYTES,
        fault_hardware_and_transport_bytes=fault_bytes,fault_fixture_stack_bytes=FAULT_STACK_BYTES,
        complete_real_syscall_glue_and_eight_object_call_chain=True,full_default_runtime_stack_proved=False,
        reachable_functions=len(analyzer.functions),reachable_instructions=len(analyzer.decoded_reachable))

def symbol_rows(native,linked):
    image=native.elf(Path(linked).read_bytes());symbols=image["symbols"];user=image["sections"][".user"]
    result={n:r["value"] for n,r in symbols.items()}
    assert symbols["user_code_start"]["value"]==user["address"] and symbols["user_code_end"]["value"]==user["address"]+user["size"]
    assert 1<=user["size"]<=PAGE
    result["user_runtime_probe"]=USER_CODE+result["user_probe_fault"]-result["user_code_start"]
    result["user_runtime_return"]=USER_CODE+result["user_after_syscall"]-result["user_code_start"]
    result["user_runtime_done"]=USER_CODE+result["user_after_done"]-result["user_code_start"]
    return result,user["data"]

def bind_program(native,reference,built,report):
    output=Path(report["output"]).resolve();variant=report["variant"]
    assert report["schema"]==SCHEMA and report["status"]=="BUILT" and variant in plans()
    expected=fixture(reference,variant);rows=plans()[variant];plan=encoded_plan(rows)
    assert report["plan"]==[list(row) for row in rows]
    for name,raw in (("owner.bin",expected["owner"]),("plan.bin",plan),
        ("guest-brk-layout.inc","".join(".equ %s,%d\n"%item for item in LAYOUT.items()).encode()),
        ("guest.ld",LINKER.encode()),("guest.S",ASM.read_bytes())):
        bytes_equal((output/name).read_bytes(),raw,name)
    assert report["inputs"]=={n:identity(output/n) for n in ("owner.bin","plan.bin","guest-brk-layout.inc","guest.ld","guest.S")}
    components=native._load_components(built);objects=native._rows(components,built["zero"],built["caller"])
    path64=output/"guest64.elf";path32=output/"guest32.elf"
    binding=native.native_binding(objects,path64)
    assert report["native_binding"]==binding
    # SUBALIGN(1) leaves no unknown executable padding or tail in .text.
    text=native.elf(path64.read_bytes())["sections"][".text"];cursor=text["address"]
    for row in binding["all_object_text"]:
        assert row["base"]==cursor;cursor+=row["text_bytes"]
    assert cursor==text["address"]+text["size"]
    assert report["architecture_binding"]==architecture_binding(native,output/"guest.o",path64)
    assert report["loader_projection"]==loader_projection(native,path64,path32)
    symbols,user=symbol_rows(native,path64)
    assert report["symbols"]==symbols and report["user_code"]==dict(bytes=len(user),sha256=sha(user))
    parsed=native.elf(path64.read_bytes())
    bytes_equal(parsed["sections"][".owner"]["data"],expected["owner"],"linked-owner")
    bytes_equal(parsed["sections"][".userplan"]["data"],plan,"linked-plan")
    assert symbols["user_plan_end"]-symbols["user_plan_start"]==len(plan)
    assert parsed["sections"][".owner"]["address"]==OWNER_BASE
    assert parsed["sections"][".paging"]["address"]==PAGING_BASE
    assert (symbols["kernel_stack"],symbols["kernel_stack_top"]-symbols["kernel_stack"])==(KERNEL_STACK_BASE,KERNEL_STACK_BYTES)
    assert (symbols["fault_stack"],symbols["fault_stack_top"]-symbols["fault_stack"])==(FAULT_STACK_BASE,FAULT_STACK_BYTES)
    assert report["stack"]==full_stack(native,path64)
    assert [c["name"] for c in report["commands"]]==["assemble","link","projection"]
    for command in report["commands"]:
        assert command["returncode"]==0 and command["started_ns"]<=command["ended_ns"]
        for key in ("stdout","stderr"):
            assert command[key]==identity(output/(command["name"]+"."+key))
        assert command==json.loads((output/(command["name"]+".command.json")).read_bytes())
    for name,item in report["tools"].items():assert identity(item["path"])==item
    assert report["commands"][0]["argv"]==[report["tools"]["as"]["path"],"--64","-I",str(output),"-o",str(output/"guest.o"),str(output/"guest.S")]
    assert report["commands"][2]["argv"]==[report["tools"]["objcopy"]["path"],"-O","elf32-i386",str(path64),str(path32)]
    link=report["commands"][1]["argv"]
    assert link[:10]==[report["tools"]["ld"]["path"],"--no-undefined","--build-id=none","-z","noexecstack","-T",str(output/"guest.ld"),"-o",str(path64),str(output/"guest.o")]
    assert len(link)==18 and all(p.startswith("/proc/self/fd/") for p in link[10:])
    assert report["sealed_object_sha256"]==[objects[n]["object_sha256"] for n in native.OBJECT_ORDER]
    assert report["scope"]==dict(component_only=True,host_privileged_calls=0,guest_executions=0,
        physical_commit_qualified=False,default_syscall_12_route=False,full_runtime_qualified=False,
        all_anonymous_consumers_v2=False,usercopy_v2=False,full_linux_acceptance="HOLD")
    return report

def build(output,native,reference,built,variant):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    report=dict(schema=SCHEMA,status="BUILDING",output=str(output),variant=variant)
    try:
        f=fixture(reference,variant);rows=plans()[variant]
        (output/"owner.bin").write_bytes(f["owner"]);(output/"plan.bin").write_bytes(encoded_plan(rows))
        (output/"guest-brk-layout.inc").write_text("".join(".equ %s,%d\n"%item for item in LAYOUT.items()))
        (output/"guest.ld").write_text(LINKER);(output/"guest.S").write_bytes(ASM.read_bytes())
        tools={n:Path(shutil.which(n)).resolve() for n in ("as","ld","objcopy")}
        report["tools"]={n:identity(p) for n,p in tools.items()}
        report["commands"]=[run_command(output,"assemble",[tools["as"],"--64","-I",output,"-o",output/"guest.o",output/"guest.S"])]
        components=native._load_components(built);objects=native._rows(components,built["zero"],built["caller"])
        paths=[objects[n]["path"] for n in native.OBJECT_ORDER];hashes=[objects[n]["object_sha256"] for n in native.OBJECT_ORDER]
        with native.sealed_objects(paths,hashes) as snap:
            report["commands"].append(run_command(output,"link",[tools["ld"],"--no-undefined","--build-id=none",
                "-z","noexecstack","-T",output/"guest.ld","-o",output/"guest64.elf",output/"guest.o",*snap["paths"]],pass_fds=snap["descriptors"]))
            assert [p.read_bytes() for p in snap["paths"]]==snap["payloads"]
            native.verify_originals(paths,snap["payloads"])
        report["commands"].append(run_command(output,"projection",[tools["objcopy"],"-O","elf32-i386",output/"guest64.elf",output/"guest32.elf"]))
        report["native_binding"]=native.native_binding(objects,output/"guest64.elf")
        report["architecture_binding"]=architecture_binding(native,output/"guest.o",output/"guest64.elf")
        report["loader_projection"]=loader_projection(native,output/"guest64.elf",output/"guest32.elf")
        report["stack"]=full_stack(native,output/"guest64.elf")
        symbols,user=symbol_rows(native,output/"guest64.elf")
        report.update(status="BUILT",plan=[list(row) for row in rows],symbols=symbols,
            user_code=dict(bytes=len(user),sha256=sha(user)),sealed_object_sha256=hashes,
            inputs={n:identity(output/n) for n in ("owner.bin","plan.bin","guest-brk-layout.inc","guest.ld","guest.S")},
            scope=dict(component_only=True,host_privileged_calls=0,guest_executions=0,
                physical_commit_qualified=False,default_syscall_12_route=False,full_runtime_qualified=False,
                all_anonymous_consumers_v2=False,usercopy_v2=False,full_linux_acceptance="HOLD"))
        bind_program(native,reference,built,report)
    except BaseException as error:
        report.update(status="FAIL",error=repr(error));raise
    finally:save(output/"build-report.json",report)
    return report

def initial_paging(reference,owner):
    raw=bytearray(PAGING_BYTES)
    for at,value in ((0,PAGING_BASE+4096+7),(2048,PAGING_BASE+4096+3),
        (4096,PAGING_BASE+8192+7),(4104,PAGING_BASE+16384+7),
        (16384,PAGING_BASE+20480+7),(16392,OWNER_BASE+32768+u64(owner,280)*PAGE+7)):
        put64(raw,at,value)
    for i in range(512):put64(raw,8192+i*8,i*0x200000|0x83)
    frames=struct.unpack_from("<6Q",owner,CLAIM_OFFSET+128)
    put64(raw,20480,frames[1]|5);put64(raw,20480+16,frames[0]|NX|7)
    for i in range(4):put64(raw,20480+(4+i)*8,frames[2+i]|NX|7)
    return raw

def normalize_owner(observed,expected):
    value=bytearray(observed);active=u64(expected,280);at=32768+active*PAGE
    for i in range(64):
        e=u64(expected,at+i*8)
        if e:put64(value,at+i*8,u64(value,at+i*8)&~0x60)
    return bytes(value)

def normalize_paging(observed,expected):
    value=bytearray(observed)
    for base in (0,4096,16384):
        for i in range(512):
            at=base+i*8
            if u64(expected,at):put64(value,at,u64(value,at)&~0x20)
    for base in (8192,20480):
        for i in range(512):
            at=base+i*8
            if u64(expected,at):put64(value,at,u64(value,at)&~0x60)
    return bytes(value)

def parse_records(raw):
    assert raw and len(raw)%RECORD_BYTES==0,("incomplete debugcon records",len(raw),RECORD_BYTES)
    result=[]
    for ordinal,at in enumerate(range(0,len(raw),RECORD_BYTES)):
        header=struct.unpack_from("<16Q",raw,at)
        assert raw[at:at+8]==b"HKBKQ001" and header[1]==ordinal and header[11]==PAYLOAD_BYTES and header[14:]==(0,0)
        assert header[2] in (1,2,3,4),dict(fatal_or_unknown_header=list(header))
        cursor=at+128;parts={}
        for name,size in (("owner",OWNER_BYTES),("paging",PAGING_BYTES),("pool",POOL_BYTES),
            ("kernel_stack",KERNEL_STACK_BYTES),("fault_stack",FAULT_STACK_BYTES)):
            parts[name]=raw[cursor:cursor+size];cursor+=size
        result.append(dict(header=header,**parts))
    return result

def observe_bytes(native,reference,program,raw):
    variant=program["variant"];rows=plans()[variant];f=fixture(reference,variant)
    owner=bytearray(f["owner"]);paging=initial_paging(reference,owner)
    symbols,user=symbol_rows(native,Path(program["output"])/"guest64.elf")
    pool=bytearray(b"\xa5"*POOL_BYTES);frames=struct.unpack_from("<6Q",owner,CLAIM_OFFSET+128)
    for frame in frames:pool[frame-POOL_BASE:frame-POOL_BASE+PAGE]=bytes(PAGE)
    pool[frames[1]-POOL_BASE:frames[1]-POOL_BASE+len(user)]=user
    plan=encoded_plan(rows);pool[frames[2]-POOL_BASE:frames[2]-POOL_BASE+len(plan)]=plan
    records=parse_records(raw);cursor=0;fault=(0,0,0);physical=[];syscalls=[];faults=[];observations=[]
    stack_max=program["stack"]["maximum_with_entry_return_bytes"]
    fault_max=program["stack"]["fault_hardware_and_transport_bytes"]
    peak_kernel=0;peak_fault=0
    def observe(kind,step,number,status,rip,rsp):
        nonlocal cursor,peak_kernel,peak_fault
        assert cursor<len(records),("missing record",kind,step)
        record=records[cursor];h=record["header"]
        assert h[2:7]==(kind,step,number,status,PAGING_BASE),("header",cursor,list(h),kind,step,number,status)
        assert h[7:10]==fault and h[10]==LAYOUT["KERNEL_STACK_TOP"]-16
        assert h[12:14]==(rip,rsp)
        bytes_equal(normalize_owner(record["owner"],owner),bytes(owner),"record-%d-owner"%cursor)
        bytes_equal(normalize_paging(record["paging"],paging),bytes(paging),"record-%d-paging"%cursor)
        bytes_equal(record["pool"],bytes(pool),"record-%d-physical-pool"%cursor)
        kernel=record["kernel_stack"];faultstack=record["fault_stack"]
        changed=[i for i,v in enumerate(kernel) if v!=0xcc]
        k=KERNEL_STACK_BYTES-min(changed) if changed else 0
        changed=[i for i,v in enumerate(faultstack) if v!=0xa7]
        d=FAULT_STACK_BYTES-min(changed) if changed else 0
        assert k<=stack_max and d<=fault_max,("observed stack outside static call chain",k,stack_max,d,fault_max)
        assert kernel[:PAGE]==b"\xcc"*PAGE and faultstack[:PAGE-fault_max]==b"\xa7"*(PAGE-fault_max)
        peak_kernel=max(peak_kernel,k);peak_fault=max(peak_fault,d)
        observations.append(dict(record=cursor,kind=kind,step=step,number=number,status=status,
            complete_owner_sha256=sha(record["owner"]),complete_paging_sha256=sha(record["paging"]),
            complete_pool_sha256=sha(record["pool"]),kernel_stack_changed_extent=k,fault_stack_changed_extent=d))
        cursor+=1
    attached=reference.attach(reference.RANGES,bytes(owner),HEAP_CEILING)
    assert attached["status"]==0;owner[:]=attached["owner"]
    observe(1,MASK,0,0,0,0)
    def physical_address(address):
        if USER_CODE<=address<USER_CODE+0x200000:
            index=(address-USER_CODE)//PAGE;entry=u64(paging,20480+index*8)
        elif ANON<=address<ANON+64*PAGE:
            index=(address-ANON)//PAGE;entry=u64(owner,32768+u64(owner,280)*PAGE+index*8)
        else:raise AssertionError(("address outside input user mappings",address))
        assert entry&1 and entry&4,("model user address absent",address,entry)
        frame=entry&0x000ffffffffff000
        assert POOL_BASE<=frame<POOL_BASE+POOL_BYTES
        return frame-POOL_BASE+address%PAGE
    def user_read(address,length):
        return bytes(pool[physical_address(address+i)] for i in range(length))
    def user_write(address,raw):
        for i,value in enumerate(raw):pool[physical_address(address+i)]=value
    for step,(kind,a,b,c) in enumerate(rows):
        if kind==0:
            owner[:CONTEXT_BYTES]=reference.request(bytes(owner[:CONTEXT_BYTES]),a)
            predicted=reference.transition(bytes(owner[POOL_OFFSET:POOL_OFFSET+12288]),
                bytes(owner[CLAIM_OFFSET:CLAIM_OFFSET+12288]),bytes(owner[:CONTEXT_BYTES]),allow_physical=True)
            for frame in predicted["zero_frames"]:
                assert POOL_BASE<=frame<POOL_BASE+POOL_BYTES
                pool[frame-POOL_BASE:frame-POOL_BASE+PAGE]=bytes(PAGE)
            owner[:CONTEXT_BYTES]=predicted["context"]
            if predicted["physical_transition"]:
                fragment=predicted["expected_heap_pte_fragment"]
                assert len(fragment)==PAGE and fragment[:8*8]==bytes(8*8) and fragment[72*8:]==bytes(PAGE-72*8)
                paging[20480+8*8:20480+72*8]=fragment[8*8:72*8]
                physical.append(dict(step=step,requested=a,zero_frames=predicted["zero_frames"],
                    released_frames=predicted["released_frames"],allocator_operations=predicted["allocator_operations"],
                    old_and_new_heap_book_and_full_physical_bytes_observed=True))
            observe(2,step,12,predicted["status"],symbols["user_runtime_return"],USER_STACK_TOP)
            syscalls.append(dict(step=step,requested=a,returned=predicted["status"],physical=predicted["physical_transition"]))
            user_write(USER_DATA+24,struct.pack("<Q",predicted["status"]))
        elif kind==1:user_write(a,bytes([b])*c)
        elif kind==2:user_write(USER_DATA+PAGE,user_read(a,b))
        else:
            assert HEAP<=a<HEAP_CEILING and u64(paging,20480+((a-USER_CODE)//PAGE)*8)==0
            fault=(a,4,symbols["user_runtime_probe"])
            observe(3,step,14,4,symbols["user_runtime_probe"],USER_STACK_TOP)
            faults.append(dict(step=step,address=a,error_code=4,retired_mapping_unreachable=True))
    observe(4,len(rows),PRIVATE_DONE,0,symbols["user_runtime_done"],USER_STACK_TOP)
    assert cursor==len(records) and len(faults)==2 and len(physical)==7
    assert sum(len(row["zero_frames"]) for row in physical)==5
    assert sum(len(row["released_frames"]) for row in physical)==4
    assert u64(owner,784)==HEAP+PAGE and u64(owner,368)==1
    original=f["owner"]
    assert owner[8192:8736]==original[8192:8736]
    assert owner[272:312]==original[272:312] and owner[320:360]==original[320:360]
    return dict(schema=OBSERVATION_SCHEMA,status="PASS",variant=variant,records=len(records),
        real_ring3_syscalls=len(syscalls),real_page_faults=len(faults),physical_transactions=len(physical),
        zeroed_pages=5,released_pages=4,syscalls=syscalls,physical=physical,faults=faults,observations=observations,
        all_complete_owner_paging_pool_bytes_compared=True,observed_heap_reads_writes=True,
        retired_translation_faults_observed=True,retained_anonymous_book_and_history_unchanged=True,
        hardware_AD_normalization_only=True,maximum_observed_kernel_stack_extent=peak_kernel,
        maximum_observed_fault_stack_extent=peak_fault,host_privileged_calls=0,
        default_syscall_12_route=False,full_runtime_qualified=False,full_linux_acceptance="HOLD")

def observe(native,reference,program,trace):
    return observe_bytes(native,reference,program,Path(trace).read_bytes())
