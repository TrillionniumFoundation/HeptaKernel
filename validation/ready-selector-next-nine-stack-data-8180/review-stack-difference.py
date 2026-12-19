# SPDX-License-Identifier: GPL-2.0-only
"""Differential proof for fixed old/new kernel object DATA; no target/tool launch."""
import collections, hashlib, json, os, re, resource, stat, struct, sys
from pathlib import Path
ROOT=Path("/tmp/heptakernel-8180-next-nine-stack-data-peer-01")
PLAN={"bytes":7741,"sha256":"5958bc91c9dac3699ce7e0a709b7dd2ff31c7f4888dc4ced3cfb3ee8983d8806","git_blob":"1288627d2ac6710a2e5a35aa73fc1707ff59e8bb"}
LIMIT=15352
TEXT_OFFSET=64
TEXT_SIZE=72470
ALLOWED={"push","mov","sub","movabs","or","and","cmp","sete","movzbl","setne","setb",
         "setbe","setae","test","je","jmp","rdmsr","shl","ud2","lock","mfence",
         "leave","ret","seta","lea","call","jb","add","shr","xor"}
def need(ok,why):
    if not ok: raise ValueError(why)
def digest(raw):
    return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),
            "git_blob":hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()}
def read_fixed_file(path,maximum=2<<20):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        first=os.fstat(fd)
        need(stat.S_ISREG(first.st_mode) and 0<=first.st_size<=maximum,"bounded regular file")
        value=bytearray()
        while len(value)<first.st_size:
            part=os.read(fd,min(65536,first.st_size-len(value)))
            need(part,"short file"); value.extend(part)
        need(os.read(fd,1)==b"","trailing file data")
        last=os.fstat(fd); at_path=os.stat(path,follow_symlinks=False)
        fingerprint=lambda s:(s.st_dev,s.st_ino,s.st_mode,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
        need(fingerprint(first)==fingerprint(last)==fingerprint(at_path),"file changed while read")
        return bytes(value)
    finally: os.close(fd)
def unique(pairs):
    value={}
    for key,item in pairs:
        need(key not in value,"duplicate JSON key"); value[key]=item
    return value
def reject_constant(value):
    raise ValueError("nonfinite JSON")
def jread(raw):
    return json.loads(raw,object_pairs_hook=unique,parse_constant=reject_constant)
def encoded(value): return (json.dumps(value,sort_keys=True,indent=2)+"\n").encode("ascii")
def save_fresh(path,raw):
    need(len(raw)<=2<<20,"bounded retained data")
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    try:
        v=memoryview(raw)
        while v:
            n=os.write(fd,v); need(n>0,"short retained write"); v=v[n:]
        os.fsync(fd)
    finally: os.close(fd)
    need(read_fixed_file(path)==raw,"retained complete readback")
def extent(raw,start,size):
    need(type(start)is int and type(size)is int and 0<=start<=len(raw)
         and 0<=size<=len(raw)-start,"whole byte extent")
    return raw[start:start+size]
def elf_layout(raw):
    need(len(raw)==73120,"fixed complete object size")
    h=struct.unpack("<16sHHIQQQIHHHHHH",extent(raw,0,64))
    magic,kind,machine,version,entry,phoff,shoff,flags,eh,phent,phnum,shent,n,strings=h
    need(magic==b"\x7fELF\x02\x01\x01"+bytes(9),"ELF64 LE identifier")
    need((kind,machine,version,entry,phoff,flags,eh,phnum,shent,n)==
         (1,62,1,0,0,0,64,0,64,7),"fixed ET_REL layout")
    need(0<strings<n and shoff+64*n==len(raw),"complete section table")
    tuples=[struct.unpack("<IIQQQQIIQQ",extent(raw,shoff+64*i,64)) for i in range(n)]
    need(tuples[0]==(0,)*10,"null section")
    names=extent(raw,tuples[strings][4],tuples[strings][5])
    need(names.startswith(b"\0") and names.endswith(b"\0"),"section strings")
    sections=[]
    for i,t in enumerate(tuples):
        at,typ,flg,va,off,size,link,info,align,entsize=t
        need(0<=at<len(names),"section name offset")
        end=names.find(b"\0",at); need(end>=at,"terminated section name")
        name=names[at:end].decode("ascii")
        extent(raw,off,size)
        sections.append(dict(index=i,name=name,type=typ,flags=flg,address=va,offset=off,
                             bytes=size,link=link,info=info,alignment=align,entry_bytes=entsize))
    byname={s["name"]:s for s in sections}
    need(len(byname)==7 and set(byname)=={"",".text",".symtab",".strtab",".shstrtab",
                                       ".note.GNU-stack",".rela.text"},"whole named profile")
    text=byname[".text"]; sym=byname[".symtab"]; st=byname[".strtab"]
    need((text["type"],text["flags"],text["offset"],text["bytes"])==(1,6,TEXT_OFFSET,TEXT_SIZE),
         "entire read/execute nonwritable text")
    need(byname[".note.GNU-stack"]["bytes"]==0 and byname[".note.GNU-stack"]["flags"]==0,
         "unchanged nonexecuting-stack note")
    need(byname[".rela.text"]["type"]==4 and byname[".rela.text"]["bytes"]==0,"no relocations")
    need(sym["type"]==2 and sym["bytes"]==72 and sym["entry_bytes"]==24
         and sym["link"]==st["index"],"three complete symbols")
    symbols_raw=extent(raw,sym["offset"],72); need(symbols_raw[:24]==bytes(24),"null symbol")
    names_raw=extent(raw,st["offset"],st["bytes"])
    symbols=[]
    for i in range(3):
        no,info,other,sec,value,size=struct.unpack("<IBBHQQ",symbols_raw[24*i:24*(i+1)])
        need(no<len(names_raw),"symbol name bounds")
        e=names_raw.find(b"\0",no); need(e>=no,"symbol name termination")
        symbols.append(dict(name=names_raw[no:e].decode("ascii"),info=info,other=other,
                            section=sec,value=value,bytes=size))
    need(symbols[1]==dict(name="",info=3,other=0,section=text["index"],value=0,bytes=0),
         "complete local section symbol")
    need(symbols[2]==dict(name="f0",info=18,other=0,section=text["index"],value=72371,bytes=99),
         "sole defined public f0 and unchanged wrapper")
    regions=[(0,64),(shoff,len(raw))]
    regions.extend((s["offset"],s["offset"]+s["bytes"]) for s in sections if s["bytes"])
    regions.sort()
    for a,b in zip(regions,regions[1:]):
        need(a[1]<=b[0] and extent(raw,a[1],b[0]-a[1])==bytes(b[0]-a[1]),
             "nonoverlapping payloads and zero padding")
    layout={"header":{"kind":kind,"machine":machine,"version":version,"entry":entry,
             "phoff":phoff,"shoff":shoff,"flags":flags,"ehsize":eh,"phentsize":phent,
             "phnum":phnum,"shentsize":shent,"shnum":n,"shstrndx":strings},
             "sections":sections,"symbols":symbols,"text_offset":TEXT_OFFSET,"text_bytes":TEXT_SIZE}
    return extent(raw,TEXT_OFFSET,TEXT_SIZE),layout
def source_rows(raw):
    text=raw.decode("ascii")
    pat=re.compile(r"^fn (f[0-9]+)\(([^)]*)\) -> \((u64|u32)\) effects\(([^)]*)\) entry\(([^)]*)\)\n",re.M)
    marks=list(pat.finditer(text))
    need(len(marks)==32 and text[:marks[0].start()].strip()==
         "hia-asm.v1 hepta.hia.program.kernel-tlb.v1 selfhost_elf\nexports(f0)","complete source header/functions")
    result=[]
    for i,m in enumerate(marks):
        name,params,ret,effects,entry=m.groups()
        args=params.split(",") if params else []
        need(1<=len(args)<=6 and all(re.fullmatch(r"[A-Za-z_][A-Za-z_0-9]*:u64",x) for x in args),
             "fixed scalar parameters")
        body=text[m.start():marks[i+1].start() if i+1<len(marks) else len(text)]
        block=None; calls=[]
        for line in body.splitlines():
            bm=re.fullmatch(r"block ([A-Za-z_][A-Za-z_0-9]*)\([^)]*\)",line)
            if bm: block=bm[1]
            if " = call(" not in line: continue
            cm=re.fullmatch(r'  ([A-Za-z_][A-Za-z_0-9]*):(u64|u32) = call\(([^)]*)\) \{"function":"(f[0-9]+)"\}',line)
            need(cm is not None and block is not None,"every source call parsed")
            value,typ,actual,target=cm.groups()
            actual=actual.split(",") if actual else []
            need(all(re.fullmatch(r"[A-Za-z_][A-Za-z_0-9]*",x) for x in actual),"scalar call operands")
            calls.append({"block":block,"target":target,"argument_count":len(actual),
                          "return_type":typ,"line":line})
        need(body.count(" = call(")==len(calls) and body.rstrip().endswith("\nend"),"whole source call coverage")
        result.append({"name":name,"arity":len(args),"parameters":["u64"]*len(args),"result":ret,
                       "header":m[0],"calls":calls,"body":body})
    names={r["name"]:r for r in result}; need(len(names)==32,"unique functions")
    need(sum(len(r["calls"]) for r in result)==41,"all 41 source calls")
    for row in result:
        for c in row["calls"]:
            need(c["target"] in names,"local source closure")
            t=names[c["target"]]
            need(c["argument_count"]==t["arity"] and c["return_type"]==t["result"],"complete scalar call ABI")
    return text,result
def decoded_old_instructions(raw,text):
    instructions=[]; headers=0
    pattern=re.compile(r"\s*([0-9a-f]+):\s*((?:[0-9a-f]{2}\s+)+)\s*(.*?)\s*")
    for line in raw.decode("ascii").splitlines():
        m=pattern.fullmatch(line)
        if m:
            at=int(m[1],16); data=bytes.fromhex(m[2]); op=" ".join(m[3].split())
            need(op and 1<=len(data)<=15,"complete instruction record")
            mnemonic=op.split(" ",1)[0]; need(mnemonic in ALLOWED,"fixed instruction vocabulary")
            instructions.append(dict(address=at,data=data,operation=op,mnemonic=mnemonic,end=at+len(data)))
        else:
            s=line.strip()
            if s=="/tmp/heptakernel-8180-ready-static-stack-k-01/object.data:     file format elf64-x86-64":
                headers+=1
            else:
                need(not s or s=="Disassembly of section .text:" or
                     re.fullmatch(r"[0-9a-f]+ <[^>]+>:",s),"no ignored disassembly text")
    need(headers==1 and len(instructions)==12069,"whole preserved disassembly")
    offset=0
    for row in instructions:
        need(row["address"]==offset and row["data"]==extent(text,offset,len(row["data"])),
             "all decoded raw instruction bytes")
        offset=row["end"]
    need(offset==len(text)==TEXT_SIZE,"whole text instruction partition")
    return instructions
def relative_target(item):
    raw=item["data"]; op=item["mnemonic"]
    if op=="call":
        need(len(raw)==5 and raw[0]==0xe8,"direct E8 call")
        delta=int.from_bytes(raw[1:],"little",signed=True)
    elif op=="jmp":
        need((len(raw)==5 and raw[0]==0xe9) or (len(raw)==2 and raw[0]==0xeb),"direct jump")
        delta=int.from_bytes(raw[1:],"little",signed=True)
    else:
        prefix={"je":(0x74,0x84),"jb":(0x72,0x82)}[op]
        need((len(raw)==2 and raw[0]==prefix[0]) or
             (len(raw)==6 and raw[:2]==bytes((0x0f,prefix[1]))),"direct conditional jump")
        delta=int.from_bytes(raw[1:] if len(raw)==2 else raw[2:],"little",signed=True)
    target=item["end"]+delta
    shown=re.fullmatch(op+r" ([0-9a-f]+)(?: <[^>]+>)?",item["operation"])
    need(shown is not None and int(shown[1],16)==target,"raw target and old disassembly agree")
    return target

def frame_records(instructions,sources,old_report):
    starts=[i for i,r in enumerate(instructions) if r["mnemonic"]=="push"]
    need(len(starts)==33 and starts[0]==0,"all 33 frame entries")
    frames=[]
    for k,start in enumerate(starts):
        body=instructions[start:starts[k+1] if k+1<len(starts) else len(instructions)]
        wrapper=k==32
        name="export_wrapper_f0" if wrapper else sources[k]["name"]
        declaration={"arity":6,"result":"u64","calls":[{"target":"f0"}]} if wrapper else sources[k]
        need(body[0]["data"]==b"\x55" and body[1]["data"]==b"\x48\x89\xe5"
             and body[2]["data"][:3]==b"\x48\x81\xec" and len(body[2]["data"])==7,"whole frame prologue")
        allocation=int.from_bytes(body[2]["data"][3:],"little")
        need(0<allocation<65536 and allocation%16==0
             and body[2]["operation"]=="sub $0x%x,%%rsp"%allocation,"fixed frame allocation")
        if wrapper:
            need(allocation==160 and len(body)==21 and body[0]["address"]==72371,"public wrapper frame")
            for a,register in enumerate(("rdi","rsi","rdx","rcx","r8","r9")):
                need(body[3+2*a]["operation"]=="mov %"+register+",%rax"
                     and body[4+2*a]["operation"]=="mov %%rax,-0x%x(%%rbp)"%(160-16*a),
                     "wrapper six scalar register captures")
            entry=body[3]["address"]
        else:
            need(body[3]["data"]==b"\x48\x8b\x04\x24"
                 and body[4]["data"]==b"\x48\x89\xb5\xf8\xff\xff\xff","probe and saved return-vector pointer")
            for a in range(declaration["arity"]):
                load,store=body[5+2*a:7+2*a]
                need(load["data"]==b"\x48\x8b\x87"+struct.pack("<i",16*a)
                     and store["data"][:3]==b"\x48\x89\x85" and len(store["data"])==7,
                     "each scalar parameter load and local capture")
            entry=body[5+2*declaration["arity"]]["address"]
        addresses={r["address"]:r for r in body}
        pred={at:set() for at in addresses}; edges={}; returns=0; refs=0; leas=set()
        before={}; after={}; framed=(-8-allocation,-8)
        for i,row in enumerate(body):
            at,op,mn,data=row["address"],row["operation"],row["mnemonic"],row["data"]
            if i==0: before[at],after[at]=(0,None),(-8,None)
            elif i==1: before[at],after[at]=(-8,None),(-8,-8)
            elif i==2: before[at],after[at]=(-8,-8),framed
            elif mn=="leave": before[at],after[at]=framed,(0,None)
            elif mn=="ret": before[at],after[at]=(0,None),(8,None)
            else: before[at]=after[at]=framed
            if i>=3:
                for token in re.findall(r"(-?0x[0-9a-f]+)?\(%rbp\)",op):
                    d=int(token or "0",16); refs+=1
                    need(-allocation<=d and d+8<=0,"every direct frame window")
                    if d+8>-8:
                        need(not wrapper and d==-8 and
                             ((i==4 and op=="mov %rsi,-0x8(%rbp)") or
                              op=="mov -0x8(%rbp),%rdx"),"no partial or unknown saved-pointer overlap")
                clean=re.sub(r"(?:-?0x[0-9a-f]+)?\(%rbp\)","FRAME",op)
                if "%rsp" in clean:
                    need(not wrapper and i==3 and op=="mov (%rsp),%rax","only fixed stack probe")
                    clean=clean.replace("(%rsp)","PROBE")
                need(re.search(r"%(?:rsp|esp|sp|spl|rbp|ebp|bp|bpl)\b",clean) is None,
                     "no additional explicit stack-register mutation")
            if mn=="lea": leas.add(at)
            if mn=="ret":
                need(data==b"\xc3" and i>=1 and body[i-1]["data"]==b"\xc9","normal leave/ret")
                if wrapper:
                    need(body[i-2]["operation"]=="mov -0x40(%rbp),%rax","wrapper exact result read")
                else:
                    need(i>=3 and body[i-3]["data"]==b"\x48\x8b\x95\xf8\xff\xff\xff"
                         and body[i-2]["data"]==b"\x48\x89\x82\x00\x00\x00\x00",
                         "callee normal return writes eight bytes to saved result vector")
                returns+=1
            if mn in ("jmp","je","jb"):
                dest=relative_target(row)
                need(dest in addresses and dest>=entry,"branch remains after function/parameter prologue")
                edges[at]=[dest] if mn=="jmp" else sorted({dest,row["end"]})
            elif mn in ("ret","ud2"): edges[at]=[]
            else: edges[at]=[row["end"]]
            for dest in edges[at]:
                need(dest in addresses,"no cross-frame fallthrough")
                pred[dest].add(at)
        for at,successors in edges.items():
            for dest in successors: need(after[at]==before[dest],"balanced normal CFG state edge")
        need(not pred[body[0]["address"]] and body[-1]["mnemonic"] in ("ret","ud2"),"closed normal frame")
        reachable=set(); todo=[body[0]["address"]]
        while todo:
            at=todo.pop()
            if at in reachable: continue
            reachable.add(at); todo.extend(edges[at])
        expected=old_report["functions"][k]
        observed={"name":name,"address":body[0]["address"],"end":body[-1]["end"],
                  "bytes":body[-1]["end"]-body[0]["address"],"allocation_bytes":allocation,
                  "entry_return_and_saved_rbp_bytes":16,"one_frame_bound_bytes":allocation+16,
                  "instruction_count":len(body),"entry_reachable_instructions":len(reachable),
                  "unreachable_instructions_statically_checked":len(body)-len(reachable),
                  "cfg_edges_checked":sum(map(len,edges.values())),
                  "cfg_join_nodes":sum(len(v)>1 for v in pred.values()),
                  "branches_checked":sum(r["mnemonic"] in ("jmp","je","jb") for r in body),
                  "return_sites_checked":returns,"trap_terminators":sum(r["mnemonic"]=="ud2" for r in body),
                  "direct_frame_memory_or_address_references_checked":refs,
                  "compiler_created_frame_pointer_escapes_checked":len(leas)}
        need(all(expected[key]==value for key,value in observed.items()),"every original frame record recomputed")
        frames.append(dict(observed,body=body,pred=pred,leas=leas,source=declaration))
    need(sum(f["return_sites_checked"] for f in frames)==104
         and sum(f["direct_frame_memory_or_address_references_checked"] for f in frames)==7656,
         "all original normal returns and direct frame windows")
    return frames

def calls_and_vectors(frames,new_text,old_report):
    by_address={f["address"]:f for f in frames}
    old_graph={}; new_graph={}; vector_rows=[]
    for f in frames:
        old_calls=[]; new_calls=[]; used=set()
        for i,r in enumerate(f["body"]):
            if r["mnemonic"]!="call": continue
            old_target=relative_target(r)
            actual=extent(new_text,r["address"],5)
            need(actual[0]==0xe8,"new actual E8 call opcode")
            new_target=r["address"]+5+int.from_bytes(actual[1:],"little",signed=True)
            need(old_target in by_address and new_target in by_address,"all old/new exact callee entries")
            old_callee=by_address[old_target]; new_callee=by_address[new_target]
            need(i>=2,"two complete call pointer instructions")
            a,b=f["body"][i-2:i]
            need(a["end"]==b["address"] and b["end"]==r["address"]
                 and len(a["data"])==len(b["data"])==7
                 and a["data"][:3]==b"\x48\x8d\xbd"
                 and b["data"][:3]==b"\x48\x8d\xb5","exact argument/result pointer LEAs")
            arg=int.from_bytes(a["data"][3:],"little",signed=True)
            ret=int.from_bytes(b["data"][3:],"little",signed=True)
            need(a["operation"]=="lea -0x%x(%%rbp),%%rdi"%(-arg)
                 and b["operation"]=="lea -0x%x(%%rbp),%%rsi"%(-ret),"signed vector operands")
            need(f["pred"][b["address"]]=={a["address"]} and f["pred"][r["address"]]=={b["address"]},
                 "both call pointer assignments dominate every call path")
            need(f["body"][i+1]["operation"]=="mov -0x%x(%%rbp),%%rax"%(-ret),"exact result read")
            used.update((a["address"],b["address"]))
            pair=[]
            for callee in (old_callee,new_callee):
                n=callee["source"]["arity"]; extent_bytes=16*(n-1)+8
                need(-f["allocation_bytes"]<=arg and arg+extent_bytes<=-8
                     and -f["allocation_bytes"]<=ret and ret+8<=-8,"whole caller vector spans")
                need(arg+extent_bytes<=ret or ret+8<=arg,"disjoint argument/result vectors")
                pair.append({"address":r["address"],"target_address":callee["address"],
                             "target_name":callee["name"],"argument_count":n,
                             "argument_offset_from_RBP":arg,"argument_read_extent":extent_bytes,
                             "return_offset_from_RBP":ret,"return_write_extent":8,
                             "callee_return_type":callee["source"]["result"],
                             "call_vector_initialization_dominates_call":True,
                             "argument_and_result_spans_in_frame_and_disjoint":True})
            need(pair[0]["argument_count"]==pair[1]["argument_count"]
                 and pair[0]["callee_return_type"]==pair[1]["callee_return_type"],"old/new callee ABI compatibility")
            old_calls.append(pair[0]); new_calls.append(pair[1])
            vector_rows.append({"caller":f["name"],"address":r["address"],"old":pair[0],"new":pair[1]})
        need(used==f["leas"],"all frame address escapes are checked call vectors")
        prior=next(x for x in old_report["functions"] if x["name"]==f["name"])
        need(old_calls==prior["calls"],"every complete original machine-call record")
        need(collections.Counter(x["target_name"] for x in old_calls)==
             collections.Counter(x["target"] for x in f["source"]["calls"]),"all original source/machine multiplicities")
        old_graph[f["name"]]=old_calls; new_graph[f["name"]]=new_calls
    need(len(vector_rows)==42,"all 42 machine calls")
    return old_graph,new_graph,vector_rows

def all_bounds(frames,graph):
    byname={f["name"]:f for f in frames}; remaining=list(byname); values={}; order=[]
    while remaining:
        ready=[n for n in remaining if all(c["target_name"] in values for c in graph[n])]
        need(ready,"acyclic direct call graph")
        for name in ready:
            children=[values[c["target_name"]] for c in graph[name]]
            best=max(children,key=lambda r:r["bytes"]) if children else {"bytes":0,"chain":[]}
            values[name]={"bytes":byname[name]["allocation_bytes"]+16+best["bytes"],
                          "chain":[name]+best["chain"]}
            remaining.remove(name); order.append(name)
    through={}
    for name in order:
        if name=="f38": through[name]=values[name]; continue
        candidates=[through[c["target_name"]] for c in graph[name] if through[c["target_name"]] is not None]
        if not candidates: through[name]=None
        else:
            best=max(candidates,key=lambda r:r["bytes"])
            through[name]={"bytes":byname[name]["allocation_bytes"]+16+best["bytes"],
                           "chain":[name]+best["chain"]}
    return values,through["export_wrapper_f0"],order

def source_and_object_delta(old_raw,new_raw,old_source,new_source,frames,old_graph,new_graph):
    before,old_rows=source_rows(old_source); after,new_rows=source_rows(new_source)
    need([r["name"] for r in old_rows]==[r["name"] for r in new_rows],"all complete function identities/order")
    byold={r["name"]:r for r in old_rows}; bynew={r["name"]:r for r in new_rows}
    for a,b in zip(old_rows,new_rows): need(a["header"]==b["header"],"all ABI/effects/entry headers unchanged")
    changes=[("f12","choose","f13"),("f10","preempt","f13"),("f31","choose","f27")]
    forward=before; reconstructed=bytearray(old_raw); patches=[]
    entry={f["name"]:f["address"] for f in frames}
    for caller,block,old_name in changes:
        source_calls=[c for c in byold[caller]["calls"] if c["block"]==block and c["target"]==old_name]
        need(len(source_calls)==1,"unique frozen source callsite")
        old_line=source_calls[0]["line"]
        new_line=old_line.replace('"function":"'+old_name+'"','"function":"f38"')
        need(forward.count(old_line)==1 and new_line in bynew[caller]["body"],"target-only source edit")
        forward=forward.replace(old_line,new_line)
        callsites=[r for r in old_graph[caller] if r["target_name"]==old_name]
        need(len(callsites)==1,"unique corresponding old machine call")
        call=callsites[0]; at=call["address"]; offset=TEXT_OFFSET+at
        need(old_raw[offset]==0xe8 and call["target_address"]==entry[old_name],"original E8/callee")
        need(byold[old_name]["parameters"]==bynew["f38"]["parameters"]==["u64"]*3
             and byold[old_name]["result"]==bynew["f38"]["result"]=="u64","three u64 inputs and u64 output")
        old_displacement=int.from_bytes(old_raw[offset+1:offset+5],"little",signed=True)
        new_displacement=entry["f38"]-(at+5)
        need(at+5+old_displacement==entry[old_name] and -(1<<31)<=new_displacement<(1<<31),"signed rel32 arithmetic")
        reconstructed[offset+1:offset+5]=struct.pack("<i",new_displacement)
        patches.append({"caller":caller,"block":block,"text_call_address":at,
                        "object_operand_offset":offset+1,"operand_bytes":4,
                        "old_target_name":old_name,"old_target_address":entry[old_name],
                        "new_target_name":"f38","new_target_address":entry["f38"],
                        "old_displacement":old_displacement,"new_displacement":new_displacement,
                        "old_instruction_hex":old_raw[offset:offset+5].hex(),
                        "new_instruction_hex":new_raw[offset:offset+5].hex(),
                        "argument_types":["u64"]*3,"return_type":"u64"})
    need(forward==after,"only three source call targets changed")
    inverse=after
    for caller,block,old_name in reversed(changes):
        old_line=next(c["line"] for c in byold[caller]["calls"] if c["block"]==block and c["target"]==old_name)
        new_line=old_line.replace('"function":"'+old_name+'"','"function":"f38"')
        need(inverse.count(new_line)==1,"unique reverse source call")
        inverse=inverse.replace(new_line,old_line)
    need(inverse==before,"whole source reverse reconstruction")
    need(bytes(reconstructed)==new_raw,"whole 73120-byte reconstruction by three rel32 operands")
    reverse=bytearray(new_raw)
    for p in patches:
        at=p["object_operand_offset"]; reverse[at:at+4]=old_raw[at:at+4]
    need(bytes(reverse)==old_raw,"whole reverse object reconstruction")
    for name,row in bynew.items():
        need(collections.Counter(c["target"] for c in row["calls"])==
             collections.Counter(c["target_name"] for c in new_graph[name]),"all new source/machine multiplicities")
    changed=[i for i,(a,b) in enumerate(zip(old_raw,new_raw)) if a!=b]
    allowed={p["object_operand_offset"]+i for p in patches for i in range(4)}
    need(set(changed)<=allowed and len(patches)==3,"no other object-byte change")
    need({p["text_call_address"] for p in patches}=={23659,27047,57738},"derived frozen three sites")
    return patches,changed

def ownership_join(data):
    old=jread(data["old-static-stack-report.json"])
    authority=jread(data["old-static-stack-author-ready.json"])
    peer=jread(data["prior-independent-peer.json"])
    need(authority["object"]==digest(data["old-object.data"]),"old object custody")
    need(authority["analysis"]["result"]==digest(data["old-static-stack-report.json"])
         and authority["analysis"]["method"]==digest(data["old-analyzer-source.txt"]),"old data analysis identity")
    need(peer["author_READY"]==digest(data["old-static-stack-author-ready.json"])
         and peer["result_reviewed"]==digest(data["old-static-stack-report.json"])
         and peer["method_reviewed"]==digest(data["old-analyzer-source.txt"])
         and peer["finding_count"]==0 and peer["original_terminal"]["exit_code"]==0,"old independent peer")
    need(old["inputs"]["object.data"]==digest(data["old-object.data"])
         and old["inputs"]["source.hepta.txt"]==digest(data["old-source.hepta"])
         and old["inputs"]["disassembly.stdout"]==digest(data["old-disassembly.stdout"]),"old exact input identities")
    campaign=jread(data["new-campaign-report.json"])
    outer=jread(data["new-campaign-original-execution.json"])
    pair=jread(data["new-pair-report.json"]); spec=jread(data["new-pair-spec.json"])
    plan=jread(data["new-compiler-plan.json"])
    need(outer["initial"]["chunk_id"]=="8fabd2" and outer["initial"]["session_id"]==68002
         and outer["original_terminal"]["chunk_id"]=="51c18d"
         and outer["original_terminal"]["exit_code"]==0,"unique original outer terminal")
    need(outer["launch"]["driver"]==digest(data["new-compiler-driver.py.txt"])
         and outer["launch"]["plan"]==digest(data["new-compiler-plan.json"]),"owner source/plan identity")
    for name in ("campaign-report.json","campaign.stdout","campaign.stderr"):
        need(outer["original_driver_files"][name]==digest(data["new-"+name]),"whole original owner streams")
    need(not data["new-campaign.stderr"],"complete empty owner stderr")
    need(campaign["status"]=="ALL_NINE_ORIGINAL_COMPILER_PAIRS_ACCEPTED"
         and campaign["actual_compiler_calls"]==18 and campaign["verified_complete_pairs"]==9
         and len(campaign["pairs"])==9 and campaign["all_original_data_postread_equal"],"whole original campaign success")
    need(campaign["method"]==outer["launch"]["driver"] and campaign["plan"]==outer["launch"]["plan"]
         and campaign["source_snapshot"]==plan["source_snapshot"]==outer["source_snapshot"]==
         "2079ec1e15bcb634c6c3a569e22a577464dacace","fixed source snapshot")
    rows=[r for r in campaign["pairs"] if r["name"]=="stack_bounded_dispatch"]
    need(len(rows)==1,"unique new stack pair"); row=rows[0]
    need(row["accepted"] and not row["timed_out"] and row["terminal"]["returncode"]==0
         and row["terminal"]["waitid_code"]==1 and row["terminal"]["waitid_status"]==0
         and row["terminal"]["no_live_group_members_before_leader_reap"],"original owned group terminal")
    need(row["pair_report"]==digest(data["new-pair-report.json"])
         and row["spec_identity"]==digest(data["new-pair-spec.json"]),"whole pair records")
    need(pair["status"]=="PASS_COMPILATION_PAIR_AND_ELF_DATA_REVIEW"
         and pair["spec"]==spec==row["spec"] and pair["spec_identity"]==row["spec_identity"]
         and pair["actual_compiler_calls"]==2 and pair["identical_outputs"]
         and pair["complete_inputs_outputs_postchecked"] and pair["first_failure"] is None,"original complete pair")
    need(data["new-object-1.data"]==data["new-object-2.data"] and
         digest(data["new-object-1.data"])==pair["output"]==row["output"],"complete new compiled object pair")
    need(data["new-source.hepta"]==data["published-source.hepta"],"compiled and published source equality")
    source_id={k:spec["source"][k] for k in ("bytes","sha256","git_blob")}
    need(source_id==digest(data["new-source.hepta"]),"compiled source complete identity")
    named=[m for m in plan["modules"] if m["name"]=="stack_bounded_dispatch"]
    need(len(named)==1 and spec["source"]==named[0]["source"] and spec["compiler"]==plan["compiler"]
         and spec["kind"]=="kernel_object" and spec["expected_exports"]==["f0"],"fixed pair plan")
    need(pair["observer"]=={k:plan["observer"][k] for k in ("bytes","sha256","git_blob")},"fixed observer")
    need(len(pair["commands"])==2,"exact two original compiler commands")
    for i,c in enumerate(pair["commands"],1):
        need(c["ordinal"]==i and c["returncode"]==0 and c["stdin"]==source_id
             and c["stdout"]==row["output"] and c["stderr"]==digest(b""),"original complete child stream records")
    lines=[jread(x) for x in data["new-campaign.stdout"].splitlines()]
    need(len(lines)==10,"whole nine-pair plus terminal stdout")
    for printed,saved in zip(lines[:-1],campaign["pairs"]):
        need(printed["pair"]==saved["name"] and printed["status"]=="ORIGINAL_PAIR_ACCEPTED"
             and printed["output"]==saved["output"] and printed["compiler_calls"]==2,"whole per-pair stdout")
    need(lines[-1]["status"]==campaign["status"] and lines[-1]["compiler_calls"]==18
         and lines[-1]["verified_complete_pairs"]==9 and lines[-1]["target_object_executions"]==0,
         "whole terminal stdout")
    need(all(campaign[k]==0 for k in ("target_object_executions","native_units","guest_boots","old_producer_replays"))
         and outer["producer_retries"]==0 and outer["kernel_objects_only_read_as_data"],"compile-only original scope")
    return old,{"campaign_report":digest(data["new-campaign-report.json"]),
                "original_outer_execution":digest(data["new-campaign-original-execution.json"]),
                "outer_initial":outer["initial"],"outer_terminal":outer["original_terminal"],
                "pair_report":digest(data["new-pair-report.json"]),"pair_terminal":row["terminal"],
                "original_campaign_compiler_calls":18,"original_stack_pair_compiler_calls":2,
                "new_compiler_calls_by_this_method":0}

def main():
    need(sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode
         and not sys.flags.optimize,"isolated Python data method")
    os.umask(0o077)
    for kind,wanted in ((resource.RLIMIT_AS,512<<20),(resource.RLIMIT_CPU,45),
                        (resource.RLIMIT_FSIZE,4<<20),(resource.RLIMIT_CORE,0)):
        soft,hard=resource.getrlimit(kind)
        value=wanted if hard==resource.RLIM_INFINITY else min(wanted,hard)
        resource.setrlimit(kind,(value,value))
    plan_raw=read_fixed_file(ROOT/"inputs.json"); need(digest(plan_raw)==PLAN,"whole fixed input plan")
    plan=jread(plan_raw)
    need(plan["root"]==str(ROOT) and plan["input_file_count"]==19 and plan["input_bytes"]==1299566,
         "fixed whole data scope")
    own=read_fixed_file(Path(__file__).absolute())
    out=ROOT/"analysis-01"; out.mkdir(mode=0o700,exist_ok=False)
    save_fresh(out/"started.json",encoded({"plan":PLAN,"method":digest(own),"subject_calls":0}))
    try:
        data={}; identities={}
        need({p.name for p in (ROOT/"inputs").iterdir()}=={r["name"] for r in plan["files"]},"whole input directory")
        for row in plan["files"]:
            value=read_fixed_file(ROOT/"inputs"/row["name"])
            need(digest(value)==row["identity"] and
                 stat.S_IMODE((ROOT/"inputs"/row["name"]).stat().st_mode)==0o600,"fixed 0600 input data")
            data[row["name"]]=value; identities[row["name"]]=digest(value)
        need(sum(map(len,data.values()))==1299566,"whole input bytes")
        old,execution=ownership_join(data)
        old_text,old_layout=elf_layout(data["old-object.data"])
        new_text,new_layout=elf_layout(data["new-object-1.data"])
        need(old_layout==new_layout,"full ELF header/section/symbol layout unchanged")
        need(digest(old_text)==old["text"],"old complete text identity")
        _,sources=source_rows(data["old-source.hepta"])
        instructions=decoded_old_instructions(data["old-disassembly.stdout"],old_text)
        frames=frame_records(instructions,sources,old)
        old_graph,new_graph,vectors=calls_and_vectors(frames,new_text,old)
        patches,changed=source_and_object_delta(data["old-object.data"],data["new-object-1.data"],
                         data["old-source.hepta"],data["new-source.hepta"],frames,old_graph,new_graph)
        prior,prior_helper,old_order=all_bounds(frames,old_graph)
        current,current_helper,new_order=all_bounds(frames,new_graph)
        for f in old["functions"]:
            need(prior[f["name"]]==f["transitive_fixed_frame_bound"],"every one of 33 original recursive values")
        need(prior["export_wrapper_f0"]==old["conditional_export_fixed_frame_bound"]
             and prior_helper==old["conditional_export_path_via_new_selector_bound"],"both original export bounds")
        need(old["declared_budget"]["fixed_frame_limit_bytes"]==LIMIT==16376-512-512,"unchanged declared stack budget")
        need(current["export_wrapper_f0"]["bytes"]<=LIMIT and current_helper is not None,"new conditional bound fits")
        new_source_rows=source_rows(data["new-source.hepta"])[1]
        source_records=[{"name":a["name"],"header":a["header"].strip(),
                         "old_definition":digest(a["body"].encode("ascii")),
                         "new_definition":digest(b["body"].encode("ascii")),
                         "old_calls":[c["target"] for c in a["calls"]],
                         "new_calls":[c["target"] for c in b["calls"]]}
                        for a,b in zip(sources,new_source_rows)]
        frame_summary=[]
        for f in frames:
            row={k:v for k,v in f.items() if k not in ("body","pred","leas","source")}
            row.update(old_recursive=prior[f["name"]],new_recursive=current[f["name"]],
                       old_calls=[c["target_name"] for c in old_graph[f["name"]]],
                       new_calls=[c["target_name"] for c in new_graph[f["name"]]])
            frame_summary.append(row)
        result={"schema":"heptakernel.next-nine-stack-object-differential-review.v1",
                "status":"EXACT_THREE_CALL_OPERAND_DELTA_CONDITIONAL_STACK_LIMIT_MET",
                "method":digest(own),"input_plan":PLAN,"input_identities":identities,
                "original_compile_execution_binding":execution,
                "old_object":digest(data["old-object.data"]),"new_object":digest(data["new-object-1.data"]),
                "old_text":digest(old_text),"new_text":digest(new_text),
                "whole_ELF_layout_equal":True,"ELF_layout":old_layout,
                "whole_object_bytes_reconstructed":73120,"reverse_object_reconstruction_equal":True,
                "only_changed_byte_offsets":changed,"actual_changed_bytes":len(changed),
                "operand_patches":patches,"non_call_operand_bytes_unchanged":True,
                "source_complete_forward_and_inverse_equal":True,"source_functions":source_records,
                "source_call_count":41,"machine_call_count":42,"machine_frame_count":33,
                "complete_old_disassembly_instruction_count":len(instructions),
                "complete_old_disassembly_raw_bytes":TEXT_SIZE,
                "new_disassembly_was_generated":False,
                "all_old_33_recursive_values_recomputed_equal":True,
                "old_topological_order":old_order,"new_topological_order":new_order,
                "all_frame_records":frame_summary,"complete_old_new_call_vectors":vectors,
                "old_conditional_export_bound":prior["export_wrapper_f0"],
                "new_conditional_export_bound":current["export_wrapper_f0"],
                "old_conditional_path_via_selector":prior_helper,
                "new_conditional_path_via_selector":current_helper,
                "declared_budget":old["declared_budget"],
                "margin_bytes":LIMIT-current["export_wrapper_f0"]["bytes"],
                "peak_reference":old["peak_reference"],
                "recurrence":"allocation + 8-byte saved RBP + 8-byte entry return + maximum child bound",
                "model_conditions":old["model_conditions"],
                "transfer_reason":"All old/new ELF metadata and every non-CALL-displacement byte are identical. Complete instruction bytes, normal frame states, returns and all caller vector windows are checked against the fixed old data; all actual new call targets and callee scalar ABIs are then joined to an acyclic graph.",
                "qualification":{"general_stack_authority":"HOLD","runtime_qualified":False,
                    "alias_safety_proved":False,"IRQ_exception_trap_handler_frames_qualified":False,
                    "nested_callback_frames_qualified":False,"physical_guards_observed":False,
                    "historical_196_runtime_cases_reused":False,"source_machine_semantic_equivalence_proved":False},
                "actions_by_this_method":{"compiler_calls":0,"target_object_executions":0,"native_units":0,
                    "guest_boots":0,"old_analyzer_calls":0,"old_project_method_calls":0,"objdump_calls":0}}
        for row in plan["files"]:
            need(read_fixed_file(ROOT/"inputs"/row["name"])==data[row["name"]],"whole input-copy postread")
            need(read_fixed_file(row["origin"])==data[row["name"]],"whole original-origin postread")
        need(read_fixed_file(ROOT/"inputs.json")==plan_raw and
             read_fixed_file(Path(__file__).absolute())==own,"whole method/input-plan postread")
        result["all_19_inputs_and_origins_postread_equal"]=True
        result["complete_input_bytes"]=sum(map(len,data.values()))
        save_fresh(out/"result.json",encoded(result))
        print(json.dumps({"status":result["status"],"object_bytes":73120,"changed_call_operands":3,
              "actual_changed_bytes":len(changed),"frames":33,"source_calls":41,"machine_calls":42,
              "bound":current["export_wrapper_f0"]["bytes"],"via_selector":current_helper["bytes"],
              "limit":LIMIT,"margin":result["margin_bytes"],"subject_calls":0},sort_keys=True))
    except BaseException as error:
        first={"type":type(error).__name__,"message":str(error)}
        try: save_fresh(out/"first-failure.json",encoded(first))
        except BaseException: pass
        try: print(json.dumps({"first_failure":first},sort_keys=True),file=sys.stderr,flush=True)
        except BaseException: pass
        raise
if __name__=="__main__": main()
