#!/usr/bin/env python3
"""Independent data-only inspection of original and recovered saved ELF outputs; no subject execution."""
from pathlib import Path
from collections import Counter
import hashlib,json,struct,stat

R=Path("/workspace/scratch/8180d1087e74/pmm-offline-independent-review-01")
T=Path("/tmp/heptakernel-8180-pmm-weight-offline-link-01")
P=Path("/workspace/scratch/8180d1087e74/pmm-weight-offline-link-source-01")

def identity(b):
    return dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest(),
                git_blob=hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest())

def read(path,expected=None,mode=None):
    before=path.lstat()
    assert stat.S_ISREG(before.st_mode) and before.st_nlink==1 and not path.is_symlink()
    if mode is not None: assert stat.S_IMODE(before.st_mode)==mode
    b=path.read_bytes()
    after=path.stat()
    assert (before.st_dev,before.st_ino,before.st_size,before.st_mtime_ns)==(after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns)
    if expected is not None: assert identity(b)==expected
    return b

def parse(b):
    h=struct.unpack_from("<16sHHIQQQIHHHHHH",b)
    assert h[0]==b"\x7fELF\x02\x01\x01"+bytes(9) and h[2:4]==(62,1)
    assert h[7]==0 and h[8]==64 and h[11]==64 and h[6]+h[12]*64==len(b)
    rows=[struct.unpack_from("<IIQQQQIIQQ",b,h[6]+i*64) for i in range(h[12])]
    assert rows[0]==(0,)*10
    def body(r):
        assert r[4]<=len(b) and (r[1]==8 or r[5]<=len(b)-r[4])
        return b"" if r[1]==8 else b[r[4]:r[4]+r[5]]
    def string(table,off):
        assert 0<=off<len(table)
        return table[off:table.index(0,off)].decode("ascii")
    names=body(rows[h[13]])
    secs={}
    for i,r in enumerate(rows):
        name=string(names,r[0])
        assert name not in secs
        assert r[8] in (0,1) or r[8]&(r[8]-1)==0
        assert not (r[2]&1 and r[2]&4)
        secs[name]=dict(index=i,row=r,data=body(r))
    sym=secs[".symtab"]["row"]
    assert sym[1]==2 and sym[9]==24 and sym[5]%24==0
    names=body(rows[sym[6]])
    symbols=[]
    for off in range(sym[4],sym[4]+sym[5],24):
        name,info,other,section,value,size=struct.unpack_from("<IBBHQQ",b,off)
        symbols.append(dict(name=string(names,name),info=info,other=other,section=section,value=value,size=size))
    assert symbols[0]==dict(name="",info=0,other=0,section=0,value=0,size=0)
    return dict(header=h,sections=secs,symbols=symbols)


def inspect_image(raw,cmd,cfg,snapshots):
    obj={p:parse(snapshots["work/"+p]) for p in cmd["objects"]}
    for p in cmd["objects"]:
        assert identity(snapshots["work/"+p])==cfg["objects"][p]["identity"]
        assert obj[p]["header"][1]==1
    image=parse(raw)
    assert image["header"][1]==2
    sections=image["sections"]
    expected_names={"",".multiboot",".text",".rodata",".bss",".symtab",".strtab",".shstrtab"}
    if cmd["typed"]:expected_names.add(".hia.abi")
    if ".data" in sections:expected_names.add(".data")
    assert set(sections)==expected_names
    assert sections[".symtab"]["row"][2]==0 and sections[".symtab"]["row"][6]==sections[".strtab"]["index"]
    assert all(sections[n]["row"][1]==3 and sections[n]["row"][2]==0 for n in (".strtab",".shstrtab"))
    assert image["header"][13]==sections[".shstrtab"]["index"]
    cursor=0x100000
    locations={}
    routes={}
    for output,names,outer,typ,flags in [
        (".multiboot",(".multiboot",),4,1,2),(".text",(".text.boot",".text"),16,1,6),
        (".rodata",(".rodata.boot",),16,1,2),(".data",(".data",),4096,1,3),
        (".bss",(".bss.boot",".bss"),4096,8,3)]:
        cursor=((cursor+outer-1)//outer)*outer
        begin=cursor
        spans=[]
        alignment=1
        for name in names:
            for path in cmd["objects"]:
                s=obj[path]["sections"].get(name)
                if s is None:continue
                a=max(1,s["row"][8])
                alignment=max(alignment,a)
                cursor=((cursor+a-1)//a)*a
                locations[(path,s["index"])]=(output,cursor)
                if s["row"][5]:
                    spans.append(dict(input=path,section=name,index=s["index"],address=cursor,size=s["row"][5],alignment=a))
                cursor+=s["row"][5]
        if output==".bss":cursor=((cursor+4095)//4096)*4096
        routes[output]=dict(address=begin,size=cursor-begin,spans=spans,type=typ,flags=flags,alignment=alignment,ceiling=max(outer,alignment))
    boundaries={"__kernel_start":0x100000,"__bss_start":routes[".bss"]["address"],"__bss_end":cursor,"__kernel_end":cursor}
    assert cursor<=0x400000 and routes[".bss"]["size"]%4==0
    assert {n for n,s in sections.items() if s["row"][2]&2}=={n for n in routes if n in sections}
    globals_=dict(boundaries)
    for path in cmd["objects"]:
        for s in obj[path]["symbols"]:
            if s["name"] and s["section"] and s["info"]>>4==1:
                assert s["name"] not in globals_
                globals_[s["name"]]=s["value"]+(0 if s["section"]==0xfff1 else locations[(path,s["section"])][1])
    assert image["header"][4]==globals_["_start"]
    equation_file=read(R/"independent-equations.json")
    assert identity(equation_file)["git_blob"]=="989420bbdf55e2372317cf11816a4bdd2484a8fd"
    equations=next(x["equations"] for x in json.loads(equation_file) if x["variant"]==cmd["variant"])
    assert len(equations)==cmd["relocations"]
    patched={}
    for path in cmd["objects"]:
        for s in obj[path]["sections"].values():
            if s["row"][2]&2 and s["row"][1]!=8:
                patched[(path,s["index"])]=bytearray(s["data"])
    
    fresh=[]
    for path in cmd["objects"]:
        for relsec in obj[path]["sections"].values():
            rr=relsec["row"]
            if rr[1]!=4:continue
            assert rr[9]==24 and rr[5]%24==0 and rr[6]==obj[path]["sections"][".symtab"]["index"]
            target=next(s for s in obj[path]["sections"].values() if s["index"]==rr[7])
            assert target["row"][2]&2 and target["row"][1]!=8
            for at in range(0,len(relsec["data"]),24):
                offset,info,A=struct.unpack_from("<QQq",relsec["data"],at)
                typ=info&0xffffffff
                assert typ in (1,2,4,10)
                sym=obj[path]["symbols"][info>>32]
                S=globals_[sym["name"]] if sym["section"]==0 else sym["value"]+(0 if sym["section"]==0xfff1 else locations[(path,sym["section"])][1])
                P=locations[(path,rr[7])][1]+offset
                value=S+A-(P if typ in (2,4) else 0)
                width=8 if typ==1 else 4
                before=target["data"][offset:offset+width]
                assert len(before)==width
                after=value.to_bytes(width,"little",signed=typ in (2,4))
                fresh.append(dict(input=path,section=rr[7],offset=offset,type=typ,symbol=sym["name"],S=S,A=A,P=P,value=value,before=before.hex(),after=after.hex()))
    assert [{k:v for k,v in row.items() if k!="symbol"} for row in fresh]==equations
    
    for r in equations:
        width=8 if r["type"]==1 else 4
        target=patched[(r["input"],r["section"])]
        assert bytes(target[r["offset"]:r["offset"]+width]).hex()==r["before"]
        assert locations[(r["input"],r["section"])][1]+r["offset"]==r["P"]
        value=r["S"]+r["A"]-(r["P"] if r["type"] in (2,4) else 0)
        assert value==r["value"]
        encoded=value.to_bytes(width,"little",signed=r["type"] in (2,4))
        assert encoded.hex()==r["after"]
        target[r["offset"]:r["offset"]+width]=encoded
    saved=json.loads(read(R/"independent-data-review.json"))
    known=next(x["patched_section_identities"] for x in saved["layouts"] if x["variant"]==cmd["variant"])
    assert {p+"#"+str(i):identity(bytes(v)) for (p,i),v in patched.items()}==known
    bindings=[]
    padding=[]
    for name,e in routes.items():
        if e["size"]==0 and name not in sections:continue
        s=sections[name]
        r=s["row"]
        assert (r[3],r[5],r[1],r[2])==(e["address"],e["size"],e["type"],e["flags"])
        assert e["alignment"]<=r[8]<=e["ceiling"] and r[3]%r[8]==0
        previous=e["address"]
        for span in e["spans"]:
            gap=span["address"]-previous
            assert 0<=gap<span["alignment"]
            if r[1]!=8:
                if gap:
                    fill=s["data"][previous-r[3]:span["address"]-r[3]]
                    assert name==".text" or fill==bytes(gap)
                    padding.append(dict(section=name,address=previous,bytes=gap,hex=fill.hex()))
                data=s["data"][span["address"]-r[3]:span["address"]-r[3]+span["size"]]
                assert data==bytes(patched[(span["input"],span["index"])])
                bindings.append(dict(**span,loaded=identity(data)))
            else:bindings.append(dict(**span,nobits=True))
            previous=span["address"]+span["size"]
        tail=r[3]+r[5]-previous
        assert tail==0 or name==".bss" and 0<=tail<4096
    h=image["header"]
    assert h[9:11]==(56,2)
    ph=[]
    for i in range(2):
        typ,flags,offset,virtual,physical,filesz,memsz,alignment=struct.unpack_from("<II6Q",raw,h[5]+56*i)
        assert typ==1 and flags==(5 if i==0 else 6) and virtual==physical
        assert alignment==4096 and virtual%4096==offset%4096 and filesz<=memsz
        assert offset<=len(raw) and filesz<=len(raw)-offset
        assert 0x100000<=virtual<virtual+memsz<=0x400000
        ph.append(dict(flags=flags,offset=offset,virtual=virtual,physical=physical,filesz=filesz,memsz=memsz,alignment=alignment))
    assert ph[0]["virtual"]==routes[".multiboot"]["address"]
    assert ph[0]["filesz"]==ph[0]["memsz"]==routes[".rodata"]["address"]+routes[".rodata"]["size"]-ph[0]["virtual"]
    assert ph[1]["virtual"]==routes[".bss"]["address"] and ph[1]["filesz"]==0 and ph[1]["memsz"]==routes[".bss"]["size"]
    assert ph[0]["virtual"]+ph[0]["memsz"]<=ph[1]["virtual"]
    for name in routes:
        if name not in sections:continue
        s=sections[name]
        owners=[p for p in ph if p["virtual"]<=s["row"][3] and s["row"][3]+s["row"][5]<=p["virtual"]+p["memsz"]]
        assert len(owners)==1
        p=owners[0]
        assert p["flags"]==(6 if name in (".data",".bss") else 5)
        delta=s["row"][3]-p["virtual"]
        if s["row"][1]==8:assert delta>=p["filesz"]
        else:
            assert delta+s["row"][5]<=p["filesz"] and s["row"][4]==p["offset"]+delta
    for p in ph:
        if p["filesz"]==0:continue
        intervals=sorted((s["row"][3]-p["virtual"],s["row"][5]) for name,s in sections.items()
                         if name in (".multiboot",".text",".rodata",".data") and p["virtual"]<=s["row"][3] and s["row"][3]+s["row"][5]<=p["virtual"]+p["filesz"])
        previous=0
        data=raw[p["offset"]:p["offset"]+p["filesz"]]
        for at,size in intervals:
            assert previous<=at and data[previous:at]==bytes(at-previous)
            previous=at+size
        assert data[previous:]==bytes(len(data)-previous)
    metadata=b""
    if cmd["typed"]:
        metadata=b"".join(obj[p]["sections"][".hia.abi"]["data"] for p in cfg["typed_order"])
        meta=sections[".hia.abi"]
        assert meta["row"][1:4]==(1,0,0) and meta["row"][8]==8 and meta["data"]==metadata
        assert identity(metadata)==cfg["whole_metadata"]
    mb=sections[".multiboot"]
    assert mb["row"][4]<8192 and mb["row"][4]%4==0 and mb["row"][5]==12
    magic,flags,checksum=struct.unpack("<III",mb["data"])
    assert magic==0x1badb002 and flags==3 and (magic+flags+checksum)&0xffffffff==0
    expected=Counter()
    provenance={}
    for path in cmd["objects"]:
        for s in obj[path]["symbols"]:
            if not s["name"] or s["section"]==0:continue
            if s["section"]==0xfff1:section,value=0xfff1,s["value"]
            else:
                target,address=locations[(path,s["section"])]
                section,value=sections[target]["index"],address+s["value"]
            key=(s["name"],s["info"],s["other"],section,value,s["size"])
            expected[key]+=1
            provenance.setdefault(key,[]).append(path)
    actual=Counter()
    script={}
    for s in image["symbols"]:
        if not s["name"]:continue
        assert s["section"]!=0
        if s["name"] in boundaries:
            assert s["name"] not in script and s["value"]==boundaries[s["name"]]
            assert s["info"]==16 and s["other"]==s["size"]==0
            script[s["name"]]=s["value"]
        else:actual[(s["name"],s["info"],s["other"],s["section"],s["value"],s["size"])]+=1
    assert script==boundaries
    def tuples(counter):
        return [dict(name=k[0],info=k[1],other=k[2],section=k[3],value=k[4],size=k[5],count=v,
                     input_provenance=provenance.get(k,[])) for k,v in sorted(counter.items())]
    missing=tuples(expected-actual)
    extra=tuples(actual-expected)
    
    marker=(Path(cmd["objects"][0]).name,4,0,0xfff1,0,0)
    assert not missing and actual-expected==Counter({marker:1})
    return dict(variant=cmd["variant"],image=identity(raw),entry=image["header"][4],
        allocated_input_section_bindings=bindings,relocations_checked=len(equations),
        all_relocation_equations=fresh,static_section_schema_checked=True,
        exact_program_headers=ph,script_boundaries=script,whole_metadata=identity(metadata),
        padding=padding,expected_named_symbols=tuples(expected),actual_named_symbols=tuples(actual),
        missing_named_symbols=missing,extra_named_symbols=extra,
        input_objects=len(cmd["objects"]),named_symbol_count=sum(actual.values())+len(script))
    

NEW=Path("/tmp/heptakernel-8180-pmm-weight-offline-link-recovery-01")
CUST=Path("/tmp/heptakernel-8180-pmm-weight-offline-link-actual-01")
OUT=Path("/tmp/heptakernel-8180-pmm-weight-offline-independent-recovery-review-01")

def idonly(r):
    return {k:r[k] for k in ("bytes","sha256","git_blob")}

def inventory(root):
    result={}
    assert not root.is_symlink()
    for path in sorted(root.rglob("*")):
        assert not path.is_symlink()
        if path.is_dir():continue
        result[str(path.relative_to(root))]=dict(**identity(read(path)),mode=stat.S_IMODE(path.stat().st_mode))
    return result

def closed(r):
    assert r["closed"] is True and r["status"]=="ALL_OWNED_CHILDREN_TERMINATED_AND_REAPED"
    assert r["signals"]==r["reaped"]==[] and r["system_wide_process_name_matching"] is False
    assert r["deadline_seconds"]==10.0 and 0<=r["seconds"]<10

cfg_raw=read(NEW/"source/config.json")
assert identity(cfg_raw)["git_blob"]=="ba613699fe44dc7d0ee0dab9405a7a71a18093fc"
cfg=json.loads(cfg_raw)
source=read(NEW/"source/observe.py")
assert identity(source)["git_blob"]=="712bc54b169727c330cdcf7433de50b28529a0e5"
request_raw=read(OUT/"recovery_request.json")
assert identity(request_raw)["git_blob"]=="9bbc959bdf9fefc43c06de669f1257d6d306c837"
request=json.loads(request_raw)
report_raw=read(NEW/"output/report.json",mode=0o600)
assert identity(report_raw)["git_blob"]=="65fb19f2834303bced6d75d7db58d0fae4242e03"
original=json.loads(report_raw)
assert original["status"]=="FOUR_REMAINING_LINKS_AND_REUSED_FIRST_IMAGE_BYTES_PASS"
assert original["linker_calls"]==4 and original["prior_original_linker_calls"]==1
assert original["total_original_linker_calls_across_attempts"]==5 and original["first_link_replayed"] is False
assert original["source"]==identity(source) and original["config"]==identity(cfg_raw)
for key in ("Analyzer_calls","assembler_calls","compiler_calls","native_calls","guest_calls","objcopy_calls","objdump_calls"):
    assert original[key]==0
assert original["inputs_preserved"] is True
assert original["runtime_activation"] is False and original["kernel_stack_proved"] is False
assert 0<original["elapsed_seconds"]<600
closed(original["final_child_closure"])
assert original["child_ownership"]["initial_children"]==[]
assert original["child_ownership"]["subreaper_enabled"] is True
snapshots={p:read(NEW/p,r["identity"],r["mode"]) for p,r in cfg["files"].items()}
assert len(snapshots)==55
before_new=inventory(NEW)
before_old=inventory(T)
assert len(before_new)==92 and len(before_old)==66
assert before_old==cfg["original_attempt"]["complete_inventory"]
oldreport_raw=read(T/"output/report.json",cfg["original_attempt"]["report"])
oldreport=json.loads(oldreport_raw)
assert oldreport["status"]=="FAIL" and oldreport["linker_calls"]==1 and oldreport["images"]==[]
assert oldreport["error"]["message"]=="all complete named symbols preserve input identities and addresses"
assert original["original_failure_report"]==identity(oldreport_raw)
assert original["reused_original_first"]["replayed"] is False
assert original["reused_original_first"]["original_status"]=="FAIL"
assert original["reused_original_first"]["command"]==oldreport["commands"][0]
assert len(original["commands"])==4 and len(original["images"])==5
assert [c["variant"] for c in original["commands"]]==["free-stale","reserved-missing","tail-dirty","noop"]
assert [c["variant"] for c in original["images"]]==[c["variant"] for c in cfg["commands"]]
assert original["images"][0]["reused_original"] is True
records=[]
images=[]
expected_new_paths=set(cfg["files"])|{"source/config.json","source/observe.py","preparation-report.json","output/report.json"}
for index,cmd in enumerate(cfg["commands"]):
    variant=cmd["variant"]
    owner=T if index==0 else NEW
    record=oldreport["commands"][0] if index==0 else original["commands"][index-1]
    expected=request["commands"][index-1] if index else json.loads(read(R/"final_request.json"))["commands"][0]
    assert record==json.loads(read(owner/("output/commands/"+variant+"/result.json"),mode=0o600))
    assert record["argv"]==expected["argv"] and record["cwd"]==expected["cwd"]
    assert record["environment"]==expected["environment"] and record["logical_argv"]==cmd["logical_argv"]
    assert record["variant"]==variant and record["started"] is True and record["returncode"]==0 and record["error"] is None
    assert record["shell"] is False and record["timeout_seconds"]==60 and record["rlimit_fsize_bytes"]==4194304
    assert 0<record["seconds"]<60
    closed(record["ownership_closure"])
    start_raw=read(owner/("output/commands/"+variant+"/start.json"),mode=0o600)
    launch_raw=read(owner/("output/commands/"+variant+"/launched.json"),mode=0o600)
    start=json.loads(start_raw)
    launch=json.loads(launch_raw)
    assert start["started"] is False and start["pid"] is None and start["argv"]==record["argv"]
    assert start["cwd"]==record["cwd"] and start["environment"]==record["environment"]
    assert launch["pid"]==record["pid"] and launch["new_session"] is True
    assert 0<launch["deadline_monotonic"]-launch["start_monotonic"]<=60
    assert set(record["streams"])=={"stdout","stderr"}
    for kind,r in record["streams"].items():
        assert r["path"]=="output/commands/"+variant+"/"+kind and r["mode"]==0o600
        assert read(owner/r["path"],idonly(r),r["mode"])==b""
    assert set(record["produced_files"])=={"image","map"}
    outputs={}
    for kind,r in record["produced_files"].items():
        suffix=cmd["target"] if kind=="image" else cmd["map"]
        assert r["path"]=="work/"+suffix and r["mode"]==(0o700 if kind=="image" else 0o600)
        outputs[kind]=read(owner/r["path"],idonly(r),r["mode"])
    image=inspect_image(outputs["image"],cmd,cfg,snapshots)
    image["map"]=identity(outputs["map"])
    binding_ref=original["images"][index]["binding"]
    assert binding_ref["path"]=="output/bindings/"+variant+".json" and binding_ref["mode"]==0o600
    binding_raw=read(NEW/binding_ref["path"],idonly(binding_ref),binding_ref["mode"])
    binding=json.loads(binding_raw)
    image["observer_binding"]=identity(binding_raw)
    if index==0:assert identity(binding_raw)["git_blob"]=="56c8af6ae8790d5cb0e6179506f4884ebe3c2893"
    assert binding["image"]==image["image"]==original["images"][index]["image"]
    assert binding["variant"]==variant and binding["entry"]==image["entry"]
    assert binding["input_objects"]==image["input_objects"]
    assert binding["relocations"]==image["relocations_checked"]==original["images"][index]["relocations"]
    assert binding["whole_metadata"]==image["whole_metadata"]==original["images"][index]["whole_metadata"]
    assert binding["script_boundaries"]==image["script_boundaries"]
    assert binding["named_symbols"]==image["named_symbol_count"]
    assert binding["linked_object_bytes_checked"] is True
    assert binding["code_executed"] is False and binding["guest_executed"] is False and binding["stack_proved"] is False
    assert [{k:v for k,v in p.items() if k!="type"} for p in binding["program_headers"]]==image["exact_program_headers"]
    assert all(p["type"]==1 for p in binding["program_headers"])
    assert len(binding["all_allocated_input_sections"])==len(image["allocated_input_section_bindings"])
    for b,s in zip(binding["all_allocated_input_sections"],image["allocated_input_section_bindings"]):
        assert b["path"]==s["input"] and b["section"]==s["section"]
        assert all(b[k]==s[k] for k in ("address","size","alignment"))
        if s.get("nobits"):
            assert b["nobits"] is True and b["file_bytes"]==0
        else:
            assert b["input_section_index"]==s["index"] and b["loaded"]==s["loaded"]
            inp=parse(snapshots["work/"+s["input"]])
            assert b["original"]==identity(inp["sections"][s["section"]]["data"])
    wanted=[]
    for eq in image["all_relocation_equations"]:
        names={s["index"]:n for n,s in parse(snapshots["work/"+eq["input"]])["sections"].items()}
        wanted.append(dict(**{k:v for k,v in eq.items() if k!="section"},input_section=names[eq["section"]]))
    assert binding["all_relocation_equations"]==wanted
    assert [{k:v for k,v in p.items() if k!="instruction_semantics_checked"} for p in binding["input_alignment_padding"]]==image["padding"]
    assert all(p["instruction_semantics_checked"] is False for p in binding["input_alignment_padding"])
    images.append(image)
    records.append(dict(variant=variant,actual=record,start=start,launched=launch,original_root=str(owner)))
    expected_new_paths.add(binding_ref["path"])
    if index:
        expected_new_paths.update("output/commands/"+variant+"/"+suffix for suffix in ("start.json","launched.json","result.json","stdout","stderr"))
        expected_new_paths.update(r["path"] for r in record["produced_files"].values())
assert set(before_new)==expected_new_paths
assert sum(x["relocations_checked"] for x in images)==2492
assert sum(x["relocations_checked"] for x in images[1:])==1993
assert {p:read(NEW/p,r["identity"],r["mode"]) for p,r in cfg["files"].items()}==snapshots
assert inventory(NEW)==before_new and inventory(T)==before_old
outer=read(Path(request["observer"]["stdout"]))
outer_stderr=read(Path(request["observer"]["stderr"]))
assert json.loads(outer)==dict(linker_calls=4,report=identity(report_raw),status=original["status"])
assert outer_stderr==b""
terminal_raw=read(Path(request["observer"]["terminal"]))
assert identity(terminal_raw)["git_blob"]=="743a9a2cfb1fa835dfb242392bc37d7b57454869"
terminal=json.loads(terminal_raw)
assert terminal["request"]==identity(request_raw) and terminal["source"]==identity(source)
assert terminal["launch"]["request"]==identity(request_raw) and terminal["launch"]["dispatched"] is True
assert terminal["launch"]["cwd"]==request["observer"]["cwd"]
env=request["observer"]["environment"]
envstr=" ".join(k+"="+("''" if v=="" else v) for k,v in env.items())
expected_launch="set -C\n"+envstr+" "+" ".join(request["observer"]["argv"])+" > "+request["observer"]["stdout"]+" 2> "+request["observer"]["stderr"]
assert terminal["launch"]["cmd"]==expected_launch
assert terminal["initial_tool_response"]["session_id"]==29442 and terminal["initial_tool_response"]["chunk_id"]=="748236"
assert terminal["terminal_tool_response"]["exit_code"]==0 and terminal["terminal_tool_response"]["chunk_id"]=="4d58c8"
assert terminal["initial_tool_response"]["output"]==terminal["terminal_tool_response"]["output"]==""
assert terminal["original_report"]==identity(report_raw) and terminal["observed_status"]==original["status"]
assert terminal["observed_new_ld_invocations"]==4 and terminal["observed_new_ld_returncodes"]==[0]*4
assert terminal["total_ld_invocations_across_attempts"]==5 and terminal["original_first_ld_replayed"] is False
assert terminal["original_failure_report_unchanged"]==identity(oldreport_raw)
assert terminal["remaining_original_inputs_preserved"] is True
prep_raw=read(NEW/"preparation-report.json",mode=0o600)
prep=json.loads(prep_raw)
assert identity(prep_raw)["git_blob"]=="808d1b9250c9501065be637e6040a9e3081d7c2e"
assert prep["status"]=="PREPARED_DATA_ONLY"
assert prep["configuration"]==identity(cfg_raw) and prep["observer"]==identity(source)
assert prep["source"]==idonly(request["preparer"])
assert prep["HIA_or_ELF_execution"] is False and prep["only_python_data_helpers_executed"] is True
assert prep["compiler_calls"]==prep["linker_calls"]==prep["guest_calls"]==0
assert prep["original_TAR_members_materialized"]==0 and prep["original_archive_decoded_again"] is False
assert {r["path"]:dict(**idonly(r),mode=r["mode"]) for r in prep["restored55_roles"]}=={p:dict(**r["identity"],mode=r["mode"]) for p,r in cfg["files"].items()}
prepsout=read(Path(request["preparation"]["stdout"]))
prepserr=read(Path(request["preparation"]["stderr"]))
preps=json.loads(prepsout)
assert preps["status"]=="PREPARED_DATA_ONLY" and preps["linker_calls"]==0 and idonly(preps["report"])==identity(prep_raw)
assert prepserr==b""
prepterm_raw=read(Path(request["preparation"]["terminal"]))
prepterm=json.loads(prepterm_raw)
assert prepterm["frozen_request"]==identity(request_raw) and prepterm["launch"]["dispatched"] is True
assert prepterm["launch"]["cwd"]==request["preparation"]["cwd"]
assert prepterm["launch"]["cmd"]=="set -C\n"+" ".join(request["preparation"]["argv"])+" > "+request["preparation"]["stdout"]+" 2> "+request["preparation"]["stderr"]
assert prepterm["initial_tool_response"]["session_id"]==41875 and prepterm["initial_tool_response"]["chunk_id"]=="d1f18e"
assert prepterm["terminal_tool_response"]["exit_code"]==0 and prepterm["terminal_tool_response"]["chunk_id"]=="1280ff"
assert prepterm["initial_tool_response"]["output"]==prepterm["terminal_tool_response"]["output"]==""
assert prepterm["report"]==identity(prep_raw) and prepterm["observed_files"]==58 and prepterm["observed_copied_roles"]==55 and prepterm["observed_subject_calls"]==0
budgets={}
for key,budget in (("initial",original["initial_budget"]),("final_before_receipt",original["final_budget_before_receipt"]),
                   ("preparation_before",prep["before_budget"]),("preparation_after",prep["after_budget_before_report"])):
    assert budget["physical_files"]==len(budget["inventory"])<=256
    assert budget["physical_bytes"]==sum(r["bytes"] for r in budget["inventory"].values())
    assert all(r["bytes"]<=67108864 for r in budget["inventory"].values())
    assert budget["total_with_pending_and_reserve"]==budget["physical_bytes"]+budget["pending_output_bytes"]+budget["reserved_receipt_bytes"]
    assert budget["total_with_pending_and_reserve"]<=budget["maximum_total_bytes"]==134217728
    assert set(budget["roots"])==set(cfg["roots"].values())
    budgets[key]={k:v for k,v in budget.items() if k!="inventory"}
oldterminal_raw=read(Path(cfg["original_attempt"]["original_execution"]["path"]),idonly(cfg["original_attempt"]["original_execution"]))
oldterminal=json.loads(oldterminal_raw)
assert oldterminal["initial_tool_response"]["session_id"]==39883 and oldterminal["initial_tool_response"]["chunk_id"]=="fde215"
assert oldterminal["terminal_tool_response"]["exit_code"]==1 and oldterminal["terminal_tool_response"]["chunk_id"]=="e001b8"
result=dict(schema="heptakernel.pmm-four-recovery-independent-saved-result-review.v1",
 status="FIVE_SAVED_IMAGES_AND_ORIGINAL_EXECUTION_RECORDS_INDEPENDENT_PASS",
 method=identity(Path(__file__).read_bytes()),configuration=identity(cfg_raw),source=identity(source),request=identity(request_raw),
 original_report=identity(report_raw),original_outer_terminal=identity(terminal_raw),terminal_record=terminal,
 original_preparation_report=identity(prep_raw),original_preparation_terminal=identity(prepterm_raw),preparation_terminal_record=prepterm,
 first_attempt_report=identity(oldreport_raw),first_attempt_status="FAIL",first_attempt_terminal=identity(oldterminal_raw),
 images=images,commands=records,original_inventory=before_old,recovery_inventory=before_new,
 inventory_counts=dict(original=66,recovery=92),whole_inputs_preserved=True,inputs_full_identity_checked=len(snapshots),
 original_linker_calls_total=5,new_linker_calls=4,original_first_link_replayed=False,
 relocations_checked=2492,new_relocations_checked=1993,budgets=budgets,
 original_outer_stdout=identity(outer),original_outer_stderr=identity(outer_stderr),
 preparation_stdout=identity(prepsout),preparation_stderr=identity(prepserr),
 subject_calls_by_reviewer=0,candidate_helpers_executed=0,compiler_calls=0,linker_calls_by_reviewer=0,native_calls=0,guest_calls=0,
 limitations=["Map files are fully hashed and custody-checked but not semantically parsed.",
              "This is inspection of saved bytes and original receipts. It is not boot, native execution, stack, IRQ or SMP evidence.",
              "The original first observer FAIL remains unchanged; its ELF bytes are separately verified."])
out=OUT/"saved-results-review.json"
assert not out.exists()
out.write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
print(json.dumps(dict(status=result["status"],report=identity(out.read_bytes()),
                     images=[dict(variant=x["variant"],image=x["image"],relocations=x["relocations_checked"],named_symbols=x["named_symbol_count"]) for x in images],
                     relocations_checked=2492,subject_calls=0),sort_keys=True))

