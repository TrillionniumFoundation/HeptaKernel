#!/usr/bin/env python3
"""Independent read-only inspection of the original failed hw link observation."""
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

report_raw=read(T/"output/report.json")
assert identity(report_raw)["git_blob"]=="7d509933e64169a45f60fa19fb4ec0a31c74347c"
original=json.loads(report_raw)
assert original["status"]=="FAIL" and original["linker_calls"]==1 and original["images"]==[]
assert original["error"]["message"]=="all complete named symbols preserve input identities and addresses"
assert original["compiler_calls"]==original["native_calls"]==original["guest_calls"]==0
cfg_raw=read(T/"source/config.json")
assert identity(cfg_raw)["git_blob"]=="b2d4fc2a6abcbaa3f200dff373766b518e440e8d"
cfg=json.loads(cfg_raw)
source=read(T/"source/observe.py")
assert identity(source)["git_blob"]=="554695cdc901bddb4bcedfcc82bfa145cfabfe38"
snapshots={p:read(T/p,r["identity"],r["mode"]) for p,r in cfg["files"].items()}
cmd=cfg["commands"][0]
request=json.loads((R/"final_request.json").read_bytes())
assert cmd["variant"]=="hw"
record=original["commands"][0]
assert len(original["commands"])==1
assert record==json.loads(read(T/"output/commands/hw/result.json"))
assert record["argv"]==request["commands"][0]["argv"] and record["cwd"]==request["commands"][0]["cwd"]
assert record["environment"]==request["commands"][0]["environment"] and record["logical_argv"]==cmd["logical_argv"]
assert record["started"] is True and record["returncode"]==0 and record["error"] is None
assert record["shell"] is False and record["timeout_seconds"]==60 and record["rlimit_fsize_bytes"]==4194304
for closure in (record["ownership_closure"],original["final_child_closure"]):
    assert closure["closed"] is True and closure["status"]=="ALL_OWNED_CHILDREN_TERMINATED_AND_REAPED"
    assert closure["signals"]==closure["reaped"]==[] and closure["system_wide_process_name_matching"] is False
start=json.loads(read(T/"output/commands/hw/start.json"))
launch=json.loads(read(T/"output/commands/hw/launched.json"))
assert start["started"] is False and start["pid"] is None and start["argv"]==record["argv"]
assert launch["pid"]==record["pid"] and launch["new_session"] is True
assert 0 < launch["deadline_monotonic"]-launch["start_monotonic"] <= 60
for kind,r in record["streams"].items():
    b=read(T/r["path"],{k:r[k] for k in ("bytes","sha256","git_blob")},r["mode"])
    assert b==b""
outputs={}
for kind,r in record["produced_files"].items():
    outputs[kind]=read(T/r["path"],{k:r[k] for k in ("bytes","sha256","git_blob")},r["mode"])
raw=outputs["image"]
assert identity(raw)["git_blob"]=="90a28f52d58f9b6ca2801d1e43943230702b5c24"
obj={p:parse(snapshots["work/"+p]) for p in cmd["objects"]}
for p in cmd["objects"]:
    assert identity(snapshots["work/"+p])==cfg["objects"][p]["identity"]
    assert obj[p]["header"][1]==1
image=parse(raw)
assert image["header"][1]==2
sections=image["sections"]
expected_names={"",".multiboot",".text",".rodata",".bss",".symtab",".strtab",".shstrtab",".hia.abi"}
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
equations=json.loads(equation_file)[0]["equations"]
assert len(equations)==499
patched={}
for path in cmd["objects"]:
    for s in obj[path]["sections"].values():
        if s["row"][2]&2 and s["row"][1]!=8:
            patched[(path,s["index"])]=bytearray(s["data"])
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
known=saved["layouts"][0]["patched_section_identities"]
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
outer=read(P/"data/original-link-observer.stdout")
outer_stderr=read(P/"data/original-link-observer.stderr")
outer_json=json.loads(outer)
assert outer_json==dict(linker_calls=1,report=identity(report_raw),status="FAIL") and outer_stderr==b""
result=dict(schema="heptakernel.pmm-original-hw-failure-independent-inspection.v1",
    status="ORIGINAL_OBSERVER_FAIL_PRESERVED_SAVED_BYTES_INSPECTED",
    original_report=identity(report_raw),original_image=identity(raw),original_map=identity(outputs["map"]),
    original_observer=identity(source),original_status=original["status"],
    original_linker_calls=1,original_linker_returncode=0,unstarted_variants=[c["variant"] for c in cfg["commands"][1:]],
    original_error=original["error"],original_command=record,original_start=start,original_launched=launch,
    final_ownership_closure=original["final_child_closure"],inputs_full_identity_checked=len(snapshots),
    allocated_input_section_bindings=bindings,relocations_checked=499,
    static_section_schema_checked=True,exact_program_headers=ph,script_boundaries=script,
    whole_metadata=identity(metadata),padding=padding,
    expected_named_symbols=tuples(expected),actual_named_symbols=tuples(actual),
    missing_named_symbols=missing,extra_named_symbols=extra,
    original_outer_stdout=identity(outer),original_outer_stderr=identity(outer_stderr),
    outer_terminal_local_file_exists=(P/"data/original-link-execution.json").exists(),
    note="The actual observer remains FAIL. This independent inspection is data only, not an observer rerun or reinterpretation of its terminal.",
    subject_calls=0,linker_calls_by_reviewer=0,compiler_calls=0,native_calls=0,guest_calls=0)
out=R/"original-hw-failure-independent-review.json"
assert not out.exists()
out.write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
print(json.dumps(dict(status=result["status"],report=identity(out.read_bytes()),
                     missing=missing,extra=extra,relocations_checked=499,subject_calls=0),sort_keys=True))
