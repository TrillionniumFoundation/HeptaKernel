#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Build, execute and independently replay real HIA cold-boot/bitmap PMM guests."""
from __future__ import annotations
import argparse, copy, dataclasses, gzip, hashlib, json, os, re, shutil, struct, subprocess, sys
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit("Guest verification requires assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT/"tests"), str(ROOT/"tools")]
import disk_init_bitmap_pmm_callers_v2_native_support as callers
import test_disk_init_memory_start as model
import test_disk_boot_memory as boot_model
import test_disk_init_bitmap_pmm_callers_v2_native as caller_model
import hia_primitives_native as native
from hia_link_scalar_support import elf, gate_call
from hia_link_views_support import abi_records, bundle
from hia_object_snapshot import sealed_objects, verify_originals
from ext2_vfs_disk_exec_build_support import image_elf
stack = native.stack
SCHEMA = "heptakernel.disk-init-bitmap-memory-guest.v2"
SELF = "tests/test_disk_init_bitmap_memory_guest_v2.py"
CATALOG = "tests/disk_init_bitmap_memory_guest_v2_sources.json"
FIXTURE = "tests/fixtures/disk_init_bitmap_memory_guest_v2.S"
LINKER = "arch/x86_64/linker.ld"
OWNER = "src/disk_boot_bitmap_memory_start_v1.hepta"
OWNER_ABI = "compatibility/disk-boot-bitmap-memory-start-v1.json"
COMPACT = "src/disk_init_memory_start_compact_v1.hepta"
COMPACT_ABI = "compatibility/disk-init-memory-start-compact-v1.json"
MASK = (1<<64)-1
GUARD = struct.pack("<Q",0x9192939495969798)*2
STATE_BYTES, MEMORY_AT, COUNTERS_AT = 77920, 16384, 77888
ROLES = tuple(callers.GRAPHS["new"]) + ("boot", "mmap", "e820", "reservation", "owner", "compact", "bad-counter")
BOOT = {"boot":("src/disk_boot_memory.hepta","native_disk_boot_memory"),
        "mmap":("src/multiboot_mmap.hepta","boot_native_mmap"),
        "e820":("src/e820_region.hepta","boot_native_e820"),
        "reservation":("src/reservation_gate.hepta","boot_native_reservation")}
PUBLIC = {**callers.PUBLIC, **{k:v[1] for k,v in BOOT.items()},
          "owner":"native_disk_boot_bitmap_memory_start",
          "compact":"native_disk_init_memory_start",
          "bad-counter":"native_disk_init_memory_start"}
GRAPH10 = tuple(callers.GRAPHS["new"]) + tuple(BOOT)
GRAPHS = {"baseline":GRAPH10, "aggregate":("compact",)+GRAPH10[1:]+("owner",),
          "bad-counter":("bad-counter",)+GRAPH10[1:]+("owner",)}
VARIANTS = {
 "baseline":(), "aggregate":("AGGREGATE_OWNER",),
 "bad-counter":("AGGREGATE_OWNER",),
 "bad-boot":("AGGREGATE_OWNER","BAD_BOOT"),
 "short-state":("AGGREGATE_OWNER","SHORT_STATE"),
 "corrupt-physical":("AGGREGATE_OWNER","CORRUPT_PHYSICAL"),
 "skip-fill":("AGGREGATE_OWNER","SKIP_FILL"),
 "stale-status":("AGGREGATE_OWNER","STALE_STATUS"),
}
NEGATIVE = {"bad-counter":"counters", "corrupt-physical":"physical",
            "skip-fill":"physical", "stale-status":"status"}
def sha(raw): return hashlib.sha256(raw).hexdigest()
def identity(path):
    path=Path(path).resolve(); raw=path.read_bytes()
    return dict(path=str(path),bytes=len(raw),sha256=sha(raw))
def save(path,value):
    Path(path).write_text(json.dumps(value,sort_keys=True,indent=2,allow_nan=False)+"\n")
def read(path): return callers.read_json(Path(path).read_bytes())
def require(ok,what):
    if not ok: raise AssertionError(what)
def source(role):
    if role in callers.GRAPHS["new"]: return callers.source_bytes(role)
    if role=="owner":
        raw=(ROOT/OWNER).read_bytes()
        require(read(ROOT/OWNER_ABI)["source_sha256"]==sha(raw),"owner source contract")
        return raw
    if role=="compact":
        raw=(ROOT/COMPACT).read_bytes(); contract=read(ROOT/COMPACT_ABI)
        require(contract["schema"]=="heptakernel.disk-init-memory-start-compact.v1","compact schema")
        require(contract["source"]==COMPACT and contract["source_sha256"]==sha(raw),"compact source contract")
        require(contract["reference_source"]=="src/disk_init_memory_start.hepta" and
                contract["reference_source_sha256"]==sha((ROOT/contract["reference_source"]).read_bytes()),"compact reference contract")
        for key,value in dict(export="native_disk_init_memory_start",profile="hepta.hia.program.disjoint.v1",
                parameters=["readbuf","mutbuf","mutbuf"],root_bytes=[16384,61504,32],result="u64",
                effects=["read","write","trap"],imports=["native_disk_init_pmm","native_disk_init_user_memory_claim"]).items():
            require(contract[key]==value,("compact ABI",key))
        require(contract["default_runtime_installed"] is False and contract["full_linux_acceptance"]=="HOLD","compact scope")
        return raw
    if role=="bad-counter":
        raw=source("compact")
        old=b'claim_count_at:usize = const() {"value":16}'
        require(raw.count(old)==1,"counter mutation anchor")
        return raw.replace(old,b'claim_count_at:usize = const() {"value":0}')
    path,public=BOOT[role]; raw=(ROOT/path).read_bytes()
    if role=="boot": return raw
    header,body=raw.split(b"\n",1)
    require(header==b"hia-asm.v1 hepta.hia.program.v8 selfhost_elf","boot provider profile")
    old=re.match(rb"fn ([A-Za-z_0-9]+)\(",body).group(1)
    require(b'"function":"'+old+b'"' not in body,"recursive renamed boot provider")
    changed=body.replace(b"fn "+old+b"(",b"fn "+public.encode()+b"(",1)
    require(changed.replace(b"fn "+public.encode()+b"(",b"fn "+old+b"(",1)==body,"provider inverse")
    return b"hia-asm.v1 hepta.hia.program.link-views.v1 selfhost_elf\nexports("+public.encode()+b")\n"+changed
def current_sources():
    paths=set(callers.REQUIRED_SOURCE_FILES)
    paths.update((SELF,CATALOG,FIXTURE,LINKER,OWNER,OWNER_ABI,COMPACT,COMPACT_ABI,"src/disk_boot_memory.hepta",
                  "src/multiboot_mmap.hepta","src/e820_region.hepta","src/reservation_gate.hepta",
                  "compatibility/disk-boot-memory-abi.json"))
    for module in tuple(sys.modules.values()):
        file=getattr(module,"__file__",None)
        if file:
            p=Path(file).resolve()
            if p.is_relative_to(ROOT) and p.suffix==".py": paths.add(str(p.relative_to(ROOT)))
    return sorted(paths)
class Commands:
    def __init__(self,output):
        self.output=Path(output)/"commands"; self.output.mkdir(); self.rows={}
    def run(self,label,argv,*,input_path=None,environment=None,allowed=(0,),timeout=120,pass_fds=()):
        require(label not in self.rows,"duplicate command")
        argv=list(map(str,argv)); base=self.output/label
        entry=dict(argv=argv,environment=environment,timeout=timeout,
                   input=None if input_path is None else identity(input_path),
                   executable=identity(argv[0]))
        save(str(base)+".command.json",entry)
        stdout_path,stderr_path=Path(str(base)+".stdout"),Path(str(base)+".stderr")
        try:
            with stdout_path.open("wb") as stdout,stderr_path.open("wb") as stderr:
                completed=subprocess.run(argv,input=None if input_path is None else Path(input_path).read_bytes(),
                    env=environment,stdout=stdout,stderr=stderr,timeout=timeout,pass_fds=pass_fds,check=False)
            result=subprocess.CompletedProcess(argv,completed.returncode,stdout_path.read_bytes(),stderr_path.read_bytes())
        except BaseException as error:
            save(str(base)+".failure.json",dict(entry,error=repr(error),
                 stdout=identity(stdout_path),stderr=identity(stderr_path)))
            raise
        entry.update(returncode=result.returncode,stdout=identity(str(base)+".stdout"),
                     stderr=identity(str(base)+".stderr"))
        save(str(base)+".status.json",entry); self.rows[label]=entry
        require(result.returncode in allowed,("command",label,result.returncode,result.stderr.decode(errors="replace")[-2000:]))
        return result

def compile_objects(out,compilers,commands):
    directory=out/"objects"; directory.mkdir(); result={}
    for role in ROLES:
        path=directory/(role+".hepta"); path.write_bytes(source(role))
        profile="views" if role in ("discover","mmap","e820","reservation") else "disjoint"
        compiler=compilers[profile]; blobs=[]
        for index in range(2):
            r=commands.run(role+"-compile-"+str(index),[compiler],input_path=path,environment={"PATH":""})
            require(not r.stderr and r.stdout[:4]==b"\x7fELF","compiler output")
            blobs.append(r.stdout)
        require(blobs[0]==blobs[1],"compile reproducibility")
        obj=directory/(role+".o"); obj.write_bytes(blobs[0]); records=abi_records(obj)
        require([r["name"] for r in records if r["kind"]==2]==[PUBLIC[role]],"public ABI")
        result[role]=dict(source=identity(path),object=identity(obj),profile=profile,abi=records)
    return result
def admit_graph(out,name,objects,core,ld,commands):
    folder=out/"graphs"/name; folder.mkdir(parents=True)
    paths={r:Path(objects[r]["object"]["path"]) for r in GRAPHS[name]}
    hashes=[identity(p)["sha256"] for p in paths.values()]
    with sealed_objects(list(paths.values()),hashes) as sealed:
        library,gate,receipt=native.prelink.load_gate(folder,core)
        packed=bundle(sealed["payloads"]); (folder/"bundle.bin").write_bytes(packed)
        code,answer,workspace=gate_call(gate,packed)
        (folder/"gate-output.bin").write_bytes(answer); (folder/"gate-workspace.bin").write_bytes(workspace)
        require(code==0 and answer[:8]==b"HIALVO01","native graph prelink")
        linked=folder/"subject.so"
        r=commands.run("graph-"+name,[ld,"-shared","--no-undefined","-Bsymbolic","--hash-style=gnu",
            "--build-id=none","-z","noexecstack","-o",linked,*sealed["paths"]],pass_fds=sealed["descriptors"])
        require(not r.stdout and not r.stderr,"graph link diagnostics")
        verify_originals(list(paths.values()),sealed["payloads"])
    row=dict(objects={k:identity(v) for k,v in paths.items()},library=identity(linked),
             prelink=dict(code=code,receipt=receipt,seals=15))
    callers.verify_gate(folder,paths,row)
    return row
def relocated_bindings(final,objects):
    text=final["sections"][".text"]; bindings=[]; ranges=[]
    for role,path in objects.items():
        parsed=elf(Path(path).read_bytes()); original=parsed["sections"][".text"]
        public=PUBLIC[role]; base=final["symbols"][public]["value"]-parsed["symbols"][public]["value"]
        wanted=bytearray(original["data"]); relocations=[]
        rel=parsed["sections"].get(".rela.text",{"data":b"","size":0})
        for offset,info,addend in struct.iter_unpack("<QQq",rel["data"]):
            target=parsed["records"][info>>32]["name"]
            require(info&0xffffffff==4 and addend==-4 and wanted[offset-1]==0xe8
                    and wanted[offset:offset+4]==bytes(4),"relocation shape")
            delta=final["symbols"][target]["value"]+addend-base-offset
            require(-(1<<31)<=delta<(1<<31),"relocation range")
            struct.pack_into("<i",wanted,offset,delta)
            relocations.append(dict(offset=offset,target=target,displacement=delta))
        at=base-text["address"]
        require(at>=0 and text["data"][at:at+len(wanted)]==wanted,("linked native text",role))
        ranges.append((base,base+len(wanted)))
        bindings.append(dict(role=role,object=identity(path),base=base,bytes=len(wanted),
                             text_sha256=sha(wanted),relocations=relocations))
    ordered=sorted(ranges)
    require(all(a[1]<=b[0] for a,b in zip(ordered,ordered[1:])),"overlapping native text")
    return bindings,ranges
def decoded_native(raw,base,decoder):
    rows=stack.decode(raw,base,decoder)
    for at,item in list(rows.items()):
        if (item.operation,item.operands)==("rep","movs BYTE PTR [rdi],BYTE PTR [rsi]"):
            require(item.raw==b"\xf3\xa4","REP MOVSB decoder normalization bytes")
            rows[at]=dataclasses.replace(item,operands="movs BYTE PTR es:[rdi],BYTE PTR ds:[rsi]")
    return rows

def image_proof(guest,image,objects,decoder,aggregate):
    left,right=image_elf(Path(guest).read_bytes()),image_elf(Path(image).read_bytes())
    require((left["bits"],right["bits"])==(64,32),"guest encodings")
    for p in (left,right):
        require(p["entry"]==p["symbols"]["_start"]["value"],"guest entry")
    def allocated(p):
        return {n:(r["address"],r["size"],r["type"],r["flags"],r["data"]) for n,r in p["sections"].items() if r["flags"]&2}
    require(allocated(left)==allocated(right),"ELF allocated-section equivalence")
    for parsed,path in ((left,guest),(right,image)):
        raw=Path(path).read_bytes()
        loads=sorted((r for r in parsed["segments"] if r["type"]==1),key=lambda r:r["address"])
        require(loads and all(r["address"]==r["physical"] and
            0x100000<=r["address"]<r["address"]+r["memory_bytes"]<=parsed["symbols"]["__kernel_end"]["value"]
            and r["flags"] in (5,6) for r in loads),"guest load segments")
        require(all(a["address"]+a["memory_bytes"]<=b["address"] for a,b in zip(loads,loads[1:])),"guest load overlap")
        for name,section in parsed["sections"].items():
            if not section["flags"]&2 or not section["size"]: continue
            first,last=section["address"],section["address"]+section["size"]
            owners=[r for r in loads if r["address"]<=first and last<=r["address"]+r["memory_bytes"]]
            require(len(owners)==1,("loaded section",name))
            segment=owners[0]
            require(bool(section["flags"]&1)==bool(segment["flags"]&2) and
                    (not section["flags"]&4 or bool(segment["flags"]&1)),"loaded section permissions")
            if section["type"]!=8:
                at=segment["offset"]+first-segment["address"]
                require(at+section["size"]<=segment["offset"]+segment["file_bytes"] and
                        raw[at:at+section["size"]]==section["data"],"actual segment bytes")
    bindings,ranges=relocated_bindings(left,objects)
    require(relocated_bindings(right,objects)[0]==bindings,"ELF native equivalence")
    symbols={n:r["value"] for n,r in left["symbols"].items()}
    require(symbols["__kernel_start"]==0x100000 and symbols["__kernel_end"]<=0x400000,"kernel range")
    require(symbols["__kernel_end"]%4096==0,"kernel end alignment")
    require(symbols["stack_top"]-symbols["stack"]==65536 and symbols["stack_top"]%16==0,"physical stack")
    require(symbols["memory"]==symbols["state"]+MEMORY_AT and
            symbols["counters"]==symbols["state"]+COUNTERS_AT and
            symbols["state_guard_after"]==symbols["state"]+STATE_BYTES,"aggregate state geometry")
    text=left["sections"][".text"]; instructions={}
    for first,last in ranges:
        instructions.update(decoded_native(text["data"][first-text["address"]:last-text["address"]],first,decoder))
    policy=stack.load_policy(); bounds={}
    for role in objects:
        public=PUBLIC[role]; analyzer=stack.Analyzer(instructions,ranges,symbols,-1,65536)
        bound=analyzer.function(symbols[public])
        require(bound["return_sites"]>0 and not analyzer.handoff_sites,"native return proof")
        need=policy["minimum_capacity_multiple"]*(bound["bytes"]+8)+policy["additional_reserve_bytes"]
        require(need<=65536,("stack policy",public,bound["bytes"],need))
        bounds[public]=dict(body_bytes=bound["bytes"],required_stack_bytes=need)
    begin=symbols["long64"]; end=min(a for a,b in ranges)
    observer=stack.decode(text["data"][begin-text["address"]:end-text["address"]],begin,decoder)
    calls=[stack.direct_target(i) for i in observer.values() if i.operation=="call"]
    wanted=[symbols[PUBLIC["owner"]]] if aggregate else [symbols[PUBLIC["boot"]],symbols[PUBLIC["memory-start"]]]
    require(calls==wanted,"observer native calls")
    require(not any(i.operation in ("push","pop","enter","leave","ret") for i in observer.values()),"observer stack debt")
    writes=[i for i in observer.values() if i.operands.split(",",1)[0] in stack.SP_NAMES]
    require(len(writes)==1 and writes[0].operation=="lea","observer stack pointer")
    return dict(native=bindings,bounds=bounds,physical_stack_bytes=65536,policy_limit=65536,
        maximum_required=max(r["required_stack_bytes"] for r in bounds.values()),
        observer_stack_debt=0,observer_call_sites=len(calls),
        kernel_end=symbols["__kernel_end"],all_allocated_sections_identical=True)

def link_image(out,variant,objects,tool_paths,commands):
    selected=variant if variant in GRAPHS else "aggregate"
    roles=GRAPHS[selected]; folder=out/"images"/variant; folder.mkdir(parents=True)
    observer=folder/"observer.o"; linked=folder/"guest.elf"; image=folder/"guest32.elf"
    args=[tool_paths["cc"],"-m64","-c","-nostdlib","-fno-pie"]
    commands.run(variant+"-observer",[*args,*("-D"+v for v in VARIANTS[variant]),ROOT/FIXTURE,"-o",observer])
    paths=[Path(objects[r]["object"]["path"]) for r in roles]
    with sealed_objects([observer,*paths],[identity(p)["sha256"] for p in [observer,*paths]]) as sealed:
        r=commands.run(variant+"-link",[tool_paths["ld"],"-nostdlib","-z","noexecstack",
            "-z","max-page-size=0x1000","-T",ROOT/LINKER,"-o",linked,*sealed["paths"]],
            pass_fds=sealed["descriptors"])
        require(not r.stdout and not r.stderr,"image link diagnostics")
        verify_originals([observer,*paths],sealed["payloads"])
    require(not commands.run(variant+"-undefined",[tool_paths["nm"],"-u",linked]).stdout,"undefined guest symbols")
    commands.run(variant+"-convert",[tool_paths["objcopy"],"-O","elf32-i386",linked,image])
    proof=image_proof(linked,image,dict(zip(roles,paths)),tool_paths["objdump"],variant!="baseline")
    return dict(variant=variant,graph=selected,observer=identity(observer),linked=identity(linked),
                image=identity(image),proof=proof)

def build(output,tools):
    output=Path(output).resolve(); output.mkdir(parents=True,exist_ok=False)
    tools=Path(tools).resolve()
    compilers={k:tools/k/("native-compiler-rebuilt-2" if k=="core" else "compiler-rebuilt-2")
               for k in ("core","views","disjoint")}
    catalog=read(ROOT/CATALOG)
    require(catalog==current_sources(),"source catalog changed")
    report=dict(schema=SCHEMA,status="FAIL",output=str(output),guest_executions=0,
                default_runtime_installed=False,full_linux_acceptance="HOLD")
    save(output/"report.json",report)
    commands=Commands(output)
    try:
        report["source_inputs"]={n:identity(ROOT/n) for n in catalog}
        for name,row in report["source_inputs"].items():
            path=output/"inputs"/name; path.parent.mkdir(parents=True,exist_ok=True)
            path.write_bytes((ROOT/name).read_bytes())
        report["compilers"]={k:identity(v) for k,v in compilers.items()}
        require(report["compilers"]["core"]["sha256"]==read(ROOT/"compatibility/hia-toolchain-lock.json")["compiler_sha256"],"core identity")
        report["qualifications"]={k:getattr(callers.original,k).validate_compiler(v.parent)
                                  for k,v in compilers.items() if k!="core"}
        tool_paths={k:Path(shutil.which(k)).resolve() for k in ("cc","ld","nm","objcopy","objdump")}
        report["tools"]={k:identity(v) for k,v in tool_paths.items()}
        report["objects"]=compile_objects(output,compilers,commands)
        report["graphs"]={name:admit_graph(output,name,report["objects"],compilers["core"],tool_paths["ld"],commands)
                          for name in GRAPHS}
        report["images"]={v:link_image(output,v,report["objects"],tool_paths,commands) for v in VARIANTS}
        report["commands"]=commands.rows
        report["artifacts"]={str(p.relative_to(output)):identity(p) for p in sorted(output.rglob("*"))
                             if p.is_file() and p!=output/"report.json"}
        report["status"]="BUILT"
    except BaseException as error:
        report["error"]=repr(error); raise
    finally:
        save(output/"report.json",report)
    return report

class Reader:
    def __init__(self,raw): self.raw=raw; self.at=0
    def take(self,n):
        require(type(n) is int and 0<=n<=len(self.raw)-self.at,("truncated trace",self.at,n))
        out=self.raw[self.at:self.at+n]; self.at+=n; return out
    def magic(self,s): require(self.take(8)==s,("trace marker",s,self.at))
    def words(self,n): return struct.unpack("<"+"Q"*n,self.take(8*n))
def decode_trace(raw):
    r=Reader(raw); r.magic(b"HKMBG001"); request=r.take(32)
    low_n,extra_n=r.words(2); kernel_end=struct.unpack_from("<Q",request,24)[0]
    require(low_n==1048576 and 0x100000<kernel_end<=0x400000 and extra_n==0x5df000-kernel_end,"physical input geometry")
    def sparse(size):
        require(size%4096==0,"sparse physical root geometry")
        pages=[]
        for _ in range(size//4096):
            flag=r.take(1)
            require(flag in (b"\x00",b"\x01"),"sparse physical page tag")
            pages.append(bytes(4096) if flag==b"\x00" else r.take(4096))
        return b"".join(pages)
    low,extra=sparse(low_n),sparse(extra_n); calls=[]; physical=None
    for index in range(2):
        r.magic(b"HKCALL01"); order,length=r.words(2)
        require(order==index,"trace call ordering")
        before=r.take(STATE_BYTES); status,=r.words(1); stages=r.words(2)
        after=r.take(STATE_BYTES); guards=r.take(16)
        calls.append(dict(index=index,length=length,before=before,status=status,stages=stages,after=after,guards=guards))
        if index==0:
            r.magic(b"HKPHYS01"); count,written,verified,stage=r.words(4)
            require(count in (0,6),"physical page count")
            addresses=r.words(count); pages=[r.take(4096) for _ in range(count)]
            physical=dict(count=count,written=written,verified=verified,stage=stage,addresses=addresses,pages=pages)
    r.magic(b"HKEND001"); require(r.at==len(raw),"trailing guest output")
    return dict(request=request,low=low,extra=extra,calls=calls,physical=physical)

def split_state(raw): return [raw[:MEMORY_AT],raw[MEMORY_AT:COUNTERS_AT],raw[COUNTERS_AT:]]
def initial_state(request):
    memory=bytearray([0xa5])*61504
    memory[:4096]=bytes(4096); memory[36864:49152]=bytes(12288); memory[49216:]=bytes(12288)
    return request+bytes(16384-32)+memory+struct.pack("<4Q",MASK,0x1234,MASK,0x5678)

def independent_boot(low,extra,before,after):
    status,receipt,canonical=boot_model.reference(low,extra,before)
    require(after[:32]==before[:32],"immutable cold-boot request")
    if status:
        require(after[32:160]==before[32:160],"refused boot receipt")
        return status,None
    require(after[32:160]==receipt,"boot receipt")
    require(after[3800:3800+len(canonical)]==canonical,"firmware canonical rows")
    fields=struct.unpack("<16Q",receipt)
    rows=list(struct.iter_unpack("<QQII",canonical))
    require(fields[3]==0,"unexpected module fixture")
    expected=model.pmm_reference.boot_fixture(rows,(),kernel_start=fields[8],kernel_end=fields[9],
        info=fields[4],map_address=fields[5],map_bytes=fields[6],flags=fields[7])
    require(model.pmm_reference.decode_boot(after)==model.pmm_reference.decode_boot(expected),"independent boot mirrors")
    return 0,expected

def compare_memory(actual,expected,initial,unconstrained):
    ranges=list(unconstrained)+[(36864+8512,64),(49216+8768,64)]
    caller_model.bytes_equal_except(actual,expected,ranges)
    for at in (36864+8512,49216+8768):
        require(actual[at+24:at+32]==initial[at+24:at+32],"private I/O gap")

def validate_trace(parsed,variant):
    aggregate=variant!="baseline"; previous=None; pages_expected=[]
    require(parsed["calls"][0]["before"]==initial_state(parsed["request"]),"guest initial state")
    statuses=[]
    for index,call in enumerate(parsed["calls"]):
        require(call["guards"]==GUARD,"state guards")
        require(call["length"]==(77919 if variant=="short-state" else STATE_BYTES),"state root length")
        if previous is not None: require(call["before"]==previous,"actual state continuity")
        before,after=split_state(call["before"]),split_state(call["after"])
        expected_stages=[MASK,MASK]
        if aggregate and call["length"]!=STATE_BYTES:
            expected_status=(-22)&MASK
            require(call["after"]==call["before"],"shape refusal state")
        else:
            boot_status=0; wanted_boot=before[0]
            if aggregate or index==0:
                boot_status,wanted_boot=independent_boot(parsed["low"],parsed["extra"],before[0],after[0])
                if not aggregate: expected_stages[0]=boot_status
            else:
                require(before[0]==after[0],"readonly boot during memory replay")
            if boot_status:
                expected_status=boot_status
                require(after[1:]==before[1:],"boot refusal preserves memory and counters")
            else:
                expected=model.predict([wanted_boot,before[1],before[2]],model.SHAPES)
                expected_status=expected["status"]
                require(call["status"]==expected_status,("status",index,call["status"],expected_status))
                require(after[2]==expected["after"][2],("counters",index))
                compare_memory(after[1],expected["after"][1],before[1],expected["unconstrained_memory_ranges"])
                if index==0: pages_expected=expected["physical_pages"]
                if not aggregate: expected_stages[1]=expected_status
        require(call["status"]==expected_status,("status",index,call["status"],expected_status))
        require(call["stages"]==tuple(expected_stages),"stage attribution")
        previous=call["after"]; statuses.append(expected_status)
    physical=parsed["physical"]
    require(physical["count"]==len(pages_expected),("physical","claim count"))
    require(list(physical["addresses"])==pages_expected,("physical","page ownership"))
    if pages_expected:
        require(len(set(pages_expected))==6,"physical alias")
        require((physical["written"],physical["verified"],physical["stage"])==(6,6,0),("physical","operation counters"))
        for index,raw in enumerate(physical["pages"]):
            wanted=struct.pack("<Q",0x3141592653580000|index)*512
            require(raw==wanted,("physical","page content",index))
    else:
        require((physical["written"],physical["verified"],physical["stage"])==(0,0,0),("physical","refused access"))
    return dict(call_records=2,statuses=statuses,physical_pages=len(pages_expected),
                written_pages=physical["written"],verified_pages=physical["verified"],
                cold_boot_owner=aggregate,physical_provenance="actual Multiboot low and extra memory")

def expected_artifacts(catalog):
    names={"inputs/"+p for p in catalog}
    names.update("objects/"+r+s for r in ROLES for s in (".hepta",".o"))
    labels=[r+"-compile-"+str(i) for r in ROLES for i in range(2)]
    labels+=["graph-"+g for g in GRAPHS]
    labels+=[v+"-"+suffix for v in VARIANTS for suffix in ("observer","link","undefined","convert")]
    names.update("commands/"+label+s for label in labels for s in (".command.json",".status.json",".stdout",".stderr"))
    names.update("graphs/"+g+"/"+n for g in GRAPHS for n in (*callers.GATE_FILES,"subject.so"))
    names.update("images/"+v+"/"+n for v in VARIANTS for n in ("observer.o","guest.elf","guest32.elf"))
    return names,set(labels)

def verify_build(report):
    require(report["schema"]==SCHEMA and report["status"]=="BUILT","build status")
    require(report["default_runtime_installed"] is False and report["full_linux_acceptance"]=="HOLD","build scope")
    require(type(report["guest_executions"]) is int and report["guest_executions"]==0,"build execution credit")
    output=Path(report["output"]); catalog=read(ROOT/CATALOG)
    require(catalog==current_sources(),"fixed source catalog")
    require(set(report["source_inputs"])==set(catalog),"source inventory")
    for name,row in report["source_inputs"].items():
        require(identity(ROOT/name)==row and (output/"inputs"/name).read_bytes()==(ROOT/name).read_bytes(),"source bytes")
    artifacts,labels=expected_artifacts(catalog)
    require(set(report["artifacts"])==artifacts,"artifact inventory")
    for name,row in report["artifacts"].items(): require(identity(output/name)==row,("artifact bytes",name))
    require(set(report["commands"])==labels,"command inventory")
    for label,row in report["commands"].items():
        require(row==read(output/"commands"/(label+".status.json")),"command receipt")
        require(row["returncode"]==0 and type(row["returncode"]) is int,"command result")
        for stream in ("stdout","stderr"):
            require(identity(output/"commands"/(label+"."+stream))==row[stream],"command stream")
        require(row["stderr"]["bytes"]==0,"build diagnostics")
        command=read(output/"commands"/(label+".command.json"))
        require(command=={k:v for k,v in row.items() if k not in ("returncode","stdout","stderr")},"command declaration")
        require(identity(row["argv"][0])==row["executable"],"command tool identity")
    require(set(report["objects"])==set(ROLES) and set(report["graphs"])==set(GRAPHS),"native inventory")
    for role,row in report["objects"].items():
        path=output/"objects"/(role+".hepta"); obj=output/"objects"/(role+".o")
        profile="views" if role in ("discover","mmap","e820","reservation") else "disjoint"
        require(row["profile"]==profile and path.read_bytes()==source(role),"object source")
        require(identity(path)==row["source"] and identity(obj)==row["object"] and abi_records(obj)==row["abi"],"object bytes")
        for i in range(2):
            cmd=report["commands"][role+"-compile-"+str(i)]
            require(cmd["argv"]==[report["compilers"][profile]["path"]] and cmd["environment"]=={"PATH":""}
                    and cmd["input"]==identity(path),"compiler invocation")
            require(Path(cmd["stdout"]["path"]).read_bytes()==obj.read_bytes(),"reproducible object")
    for k,row in report["compilers"].items(): require(identity(row["path"])==row,"compiler identity")
    require(report["compilers"]["core"]["sha256"]==read(ROOT/"compatibility/hia-toolchain-lock.json")["compiler_sha256"],"locked core")
    for name in ("views","disjoint"):
        require(report["qualifications"][name]==getattr(callers.original,name).validate_compiler(
            Path(report["compilers"][name]["path"]).parent),"compiler qualification")
    for name,row in report["graphs"].items():
        paths={r:Path(report["objects"][r]["object"]["path"]) for r in GRAPHS[name]}
        require(row["objects"]=={r:identity(p) for r,p in paths.items()},"graph object binding")
        require(identity(output/"graphs"/name/"subject.so")==row["library"],"graph library")
        callers.verify_gate(output/"graphs"/name,paths,row)
        relocated_bindings(elf(Path(row["library"]["path"]).read_bytes()),paths)
    require(set(report["images"])==set(VARIANTS),"image inventory")
    for name,row in report["images"].items():
        selected=name if name in GRAPHS else "aggregate"
        require(row["graph"]==selected and row["variant"]==name,"image role")
        for field,filename in (("observer","observer.o"),("linked","guest.elf"),("image","guest32.elf")):
            require(identity(output/"images"/name/filename)==row[field],"image identity")
        paths={r:Path(report["objects"][r]["object"]["path"]) for r in GRAPHS[selected]}
        proof=image_proof(row["linked"]["path"],row["image"]["path"],paths,report["tools"]["objdump"]["path"],name!="baseline")
        require(callers.canonical(proof)==callers.canonical(row["proof"]),"complete image proof")
    return report

def matrix():
    rows=[]
    for variant in ("baseline","aggregate"):
        rows += [(variant,board,memory) for board in ("pc","q35") for memory in (16,32,64)]
    rows += [(v,b,32) for v in ("bad-boot","short-state",*NEGATIVE) for b in ("pc","q35")]
    rows += [("aggregate",b,8) for b in ("pc","q35")]
    return rows

def qemu_argv(qemu,image,board,memory):
    return [str(qemu),"-machine",board,"-accel","tcg","-cpu","qemu64","-smp","1",
        "-m",str(memory),"-nodefaults","-display","none","-serial","none","-monitor","none",
        "-no-reboot","-kernel",str(image),"-debugcon","stdio",
        "-global","isa-debugcon.iobase=0xe9","-device","isa-debug-exit,iobase=0xf4,iosize=0x04"]

def observation(raw,variant,memory):
    parsed=decode_trace(raw)
    if variant not in NEGATIVE:
        result=validate_trace(parsed,variant)
        first=(-12)&MASK if memory==8 else ((-22)&MASK if variant in ("bad-boot","short-state") else 0)
        second=first if first else (-16)&MASK
        require(result["statuses"]==[first,second],"campaign outcome")
        require(result["physical_pages"]==(0 if first else 6),"campaign physical coverage")
        return dict(status="PASS",**result)
    try: validate_trace(parsed,variant)
    except AssertionError as error:
        payload=error.args[0]; category=payload[0] if isinstance(payload,tuple) else payload
        require(category==NEGATIVE[variant],("wrong control detection",variant,payload))
    else: raise AssertionError(("undetected control",variant))
    if variant in ("corrupt-physical","skip-fill"):
        p=parsed["physical"]
        require(p["count"]==6 and p["stage"]==91 and p["verified"]==5,"physical control stage")
        require(p["written"]==(5 if variant=="skip-fill" else 6),"physical control writes")
        for i,body in enumerate(p["pages"]):
            expected=struct.pack("<Q",0x3141592653580000|i)*512
            if variant=="corrupt-physical" and i==0:
                changed=bytearray(expected);changed[64]^=1
                require(body==changed,"corruption control byte")
            elif variant=="skip-fill" and i==5:
                require(body!=expected,"missing fill control")
            else: require(body==expected,"physical control unrelated page")
    return dict(status="DETECTED",category=NEGATIVE[variant],call_records=2,physical_pages=0,
                written_pages=0,verified_pages=0)

def execute(build_report,output,qemu=None):
    verify_build(build_report)
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    qemu=Path(qemu or shutil.which("qemu-system-x86_64")).resolve()
    require(qemu.read_bytes()[:4]==b"\x7fELF","QEMU must be the recorded executable")
    commands=Commands(output)
    report=dict(schema=SCHEMA+"-execution",status="FAIL",output=str(output),
        build=identity(Path(build_report["output"])/"report.json"),qemu=identity(qemu),runs=[],
        default_runtime_installed=False,full_linux_acceptance="HOLD")
    try:
        version=commands.run("qemu-version",[qemu,"--version"])
        require(version.stdout and not version.stderr,"QEMU version")
        for index,(variant,board,memory) in enumerate(matrix()):
            label=f"{index:02d}-{variant}-{board}-{memory}"
            image=build_report["images"][variant]["image"]
            result=commands.run(label,qemu_argv(qemu,image["path"],board,memory),
                allowed=(35,) if variant in ("corrupt-physical","skip-fill") else (33,),timeout=180)
            require(not result.stderr,"QEMU stderr")
            observed=observation(result.stdout,variant,memory)
            row=dict(label=label,variant=variant,board=board,memory_mib=memory,
                     image=image,command=commands.rows[label],observation=observed)
            report["runs"].append(row)
            print(json.dumps(dict(run=label,**observed)),flush=True)
            save(output/"report.json",report)
        report["commands"]=commands.rows
        report["totals"]=dict(guest_boots=len(report["runs"]),
            detected_controls=sum(r["observation"]["status"]=="DETECTED" for r in report["runs"]),
            call_records=sum(r["observation"]["call_records"] for r in report["runs"]),
            written_pages=sum(r["observation"]["written_pages"] for r in report["runs"]),
            verified_pages=sum(r["observation"]["verified_pages"] for r in report["runs"]))
        report["status"]="PASS"
    except BaseException as error:
        report["error"]=repr(error);raise
    finally: save(output/"report.json",report)
    return report

def verify_execution(built,result):
    verify_build(built)
    require(result["schema"]==SCHEMA+"-execution" and result["status"]=="PASS","execution status")
    require(result["default_runtime_installed"] is False and result["full_linux_acceptance"]=="HOLD","execution scope")
    require(result["build"]==identity(Path(built["output"])/"report.json"),"execution build binding")
    require(identity(result["qemu"]["path"])==result["qemu"],"QEMU identity")
    require(len(result["runs"])==len(matrix()),"execution row count")
    output=Path(result["output"]);names={"qemu-version"};observations=[]
    for index,((variant,board,memory),row) in enumerate(zip(matrix(),result["runs"],strict=True)):
        label=f"{index:02d}-{variant}-{board}-{memory}";names.add(label)
        require((row["label"],row["variant"],row["board"],row["memory_mib"])==(label,variant,board,memory),"execution matrix")
        require(type(row["memory_mib"]) is int,"memory count type")
        require(row["image"]==built["images"][variant]["image"],"executed image")
        cmd=read(output/"commands"/(label+".status.json"))
        require(cmd==row["command"]==result["commands"][label],"execution command receipt")
        require(cmd["argv"]==qemu_argv(result["qemu"]["path"],row["image"]["path"],board,memory),"QEMU arguments")
        require(cmd["executable"]==result["qemu"] and cmd["input"] is None and cmd["environment"] is None
                and cmd["timeout"]==180,"QEMU invocation")
        code=35 if variant in ("corrupt-physical","skip-fill") else 33
        require(type(cmd["returncode"]) is int and cmd["returncode"]==code,"QEMU exit")
        for stream in ("stdout","stderr"):
            require(identity(output/"commands"/(label+"."+stream))==cmd[stream],"QEMU stream identity")
        require(cmd["stderr"]["bytes"]==0,"QEMU diagnostics")
        declaration=read(output/"commands"/(label+".command.json"))
        require(declaration=={k:v for k,v in cmd.items() if k not in ("returncode","stdout","stderr")},"QEMU command declaration")
        observed=observation(Path(cmd["stdout"]["path"]).read_bytes(),variant,memory)
        require(callers.canonical(observed)==callers.canonical(row["observation"]),"saved observation")
        observations.append(observed)
    require(set(result["commands"])==names,"execution commands")
    version=result["commands"]["qemu-version"]
    require(version==read(output/"commands/qemu-version.status.json") and
            version["argv"]==[result["qemu"]["path"],"--version"] and version["returncode"]==0,"version receipt")
    for stream in ("stdout","stderr"):
        require(identity(output/"commands"/("qemu-version."+stream))==version[stream],"version stream")
    totals=dict(guest_boots=len(observations),detected_controls=sum(r["status"]=="DETECTED" for r in observations),
                call_records=sum(r["call_records"] for r in observations),
                written_pages=sum(r["written_pages"] for r in observations),
                verified_pages=sum(r["verified_pages"] for r in observations))
    require(result["totals"]==totals and all(type(v) is int for v in result["totals"].values()),"execution totals")
    require(totals==dict(guest_boots=26,detected_controls=8,call_records=52,written_pages=72,verified_pages=72),"fixed coverage")
    return dict(status="PASS",totals=totals,new_guest_boots=0,new_subject_compiles=0,new_subject_calls=0)

def replay_controls(built,result):
    sample=next(r for r in result["runs"] if r["variant"]=="aggregate" and r["memory_mib"]==32)
    raw=Path(sample["command"]["stdout"]["path"]).read_bytes(); original=decode_trace(raw)
    controls={}
    def reject(name,action):
        try: action()
        except (AssertionError,ValueError,KeyError,IndexError,TypeError): controls[name]="REJECTED"
        else: raise AssertionError(("accepted changed evidence",name))
    reject("truncated-trace",lambda:decode_trace(raw[:-1]))
    reject("trailing-trace",lambda:decode_trace(raw+b"x"))
    reject("wrong-trace-magic",lambda:decode_trace(b"WRONG001"+raw[8:]))
    mutations={
      "status":lambda p:p["calls"][0].__setitem__("status",7),
      "initial-counters":lambda p:p["calls"][0].__setitem__("before",p["calls"][0]["before"][:-1]+b"x"),
      "state-continuity":lambda p:p["calls"][1].__setitem__("before",b"x"+p["calls"][1]["before"][1:]),
      "readonly-request":lambda p:p["calls"][0].__setitem__("after",b"x"+p["calls"][0]["after"][1:]),
      "state-guard":lambda p:p["calls"][0].__setitem__("guards",bytes(16)),
      "physical-count":lambda p:p["physical"].__setitem__("count",0),
      "physical-alias":lambda p:p["physical"].__setitem__("addresses",(p["physical"]["addresses"][0],)*6),
      "physical-stage":lambda p:p["physical"].__setitem__("stage",250),
      "physical-content":lambda p:p["physical"]["pages"].__setitem__(0,bytes(4096)),
      "physical-write-count":lambda p:p["physical"].__setitem__("written",5),
    }
    for name,mutate in mutations.items():
        changed=copy.deepcopy(original);mutate(changed)
        reject(name,lambda changed=changed:validate_trace(changed,"aggregate"))
    for name,mutate in (
        ("empty-source-inventory",lambda r:r.__setitem__("source_inputs",{})),
        ("empty-artifact-inventory",lambda r:r.__setitem__("artifacts",{})),
        ("default-adoption-claim",lambda r:r.__setitem__("default_runtime_installed",True)),
        ("build-guest-credit",lambda r:r.__setitem__("guest_executions",True))):
        changed=copy.deepcopy(built);mutate(changed)
        reject(name,lambda changed=changed:verify_build(changed))
    return dict(status="PASS",controls=controls,detected=len(controls),
                new_guest_boots=0,new_subject_compiles=0,new_subject_calls=0)

def forbid_subject_execution(decoder):
    import ctypes
    original_run=subprocess.run
    def blocked(*args,**kwargs): raise AssertionError("subject execution forbidden during replay")
    def restricted(argv,*args,**kwargs):
        require(Path(str(argv[0])).resolve()==Path(decoder).resolve() and list(argv[1:6])==["-D","-z","-w","-b","binary"],
                "only recorded disassembly allowed during replay")
        return original_run(argv,*args,**kwargs)
    subprocess.run=restricted;ctypes.CDLL=blocked;native.prelink.load_gate=blocked;Commands.run=blocked

def main():
    p=argparse.ArgumentParser(description=__doc__)
    group=p.add_mutually_exclusive_group(required=True)
    group.add_argument("--build",type=Path)
    group.add_argument("--execute",type=Path,help="build report")
    group.add_argument("--replay",type=Path,help="execution report")
    group.add_argument("--freeze-sources",action="store_true")
    p.add_argument("--tools",type=Path);p.add_argument("--output",type=Path);p.add_argument("--controls",action="store_true")
    args=p.parse_args()
    if args.freeze_sources:
        save(ROOT/CATALOG,current_sources());return
    if args.build:
        require(args.tools is not None,"qualified tools directory required")
        built=build(args.build,args.tools);verify_build(built)
        print(json.dumps(dict(status="BUILT",objects=len(built["objects"]),images=len(built["images"]),
              maximum_stack=max(r["proof"]["maximum_required"] for r in built["images"].values()))));return
    require(args.output is not None,"fresh output required")
    if args.execute:
        execute(read(args.execute),args.output);return
    result=read(args.replay);built=read(result["build"]["path"])
    require(not args.output.exists(),"replay receipt must be fresh")
    forbid_subject_execution(built["tools"]["objdump"]["path"])
    receipt=verify_execution(built,result)
    if args.controls:receipt["refusal_controls"]=replay_controls(built,result)
    save(args.output,receipt);print(json.dumps(receipt))
if __name__=="__main__":main()
