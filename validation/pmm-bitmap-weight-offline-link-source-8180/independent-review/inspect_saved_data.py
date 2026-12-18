#!/usr/bin/env python3
"""Independent static/saved-data review; no project import or executable launch."""
from pathlib import Path, PurePosixPath
import ast, base64, hashlib, io, json, struct, tarfile, zlib

HERE = Path("/workspace/scratch/8180d1087e74/pmm-offline-independent-review-01")
PREP = Path("/workspace/scratch/8180d1087e74/pmm-weight-offline-link-source-01")

def ident(data):
    return dict(bytes=len(data), sha256=hashlib.sha256(data).hexdigest(),
                git_blob=hashlib.sha1(b"blob "+str(len(data)).encode()+b"\0"+data).hexdigest())

def pinned(data, expected):
    assert ident(data) == expected, (ident(data), expected)
    return data

cfg = json.loads((HERE/"configuration.json").read_bytes())
plan = json.loads((HERE/"link-plan.json").read_bytes())
observer = (HERE/"observer.py.txt").read_bytes()
assert ident(observer)["git_blob"] == "30709ae7058271f2f50d0ca7dfadd06c53c3ac0b"
assert ident((HERE/"configuration.json").read_bytes())["git_blob"] == "b2d4fc2a6abcbaa3f200dff373766b518e440e8d"
preparer = (PREP/"source/prepare_pmm_bitmap_weight_offline_links.py.in").read_bytes()
assert ident(preparer)["git_blob"] == "4adbddb04f4662ce600cbaaf4444945a1d9f35c4"
old = (HERE/"preparer.py.txt").read_bytes()
assert preparer == old.replace(b'"source_or_binary_execution": False', b'"HIA_or_ELF_execution": False, "only_python_data_helpers_executed": True')
(HERE/"final-preparer.py.txt").write_bytes(preparer)
transport = {}
for path, row in cfg["files"].items():
    if row["source"]["kind"] == "repository":
        transport[path] = pinned((PREP/"data"/path).read_bytes(), row["identity"])
enc = transport[cfg["selected_archive"]["transport"]]
assert enc.endswith(b"\n") and b"\n" not in enc[:-1]
compressed = base64.b64decode(enc[:-1], validate=True)
assert base64.b64encode(compressed)+b"\n" == enc
pinned(compressed,cfg["selected_archive"]["gzip"])
dec = zlib.decompressobj(31)
tar = dec.decompress(compressed, cfg["selected_archive"]["tar_bytes"]+1)
assert dec.eof and not dec.unused_data and not dec.unconsumed_tail
assert len(tar) == cfg["selected_archive"]["tar_bytes"]
expected_members = {r["path"]:r for r in cfg["selected_archive"]["members"]}
assert len(expected_members) == 75
members = {}
with tarfile.open(fileobj=io.BytesIO(tar),mode="r:") as tf:
    rows=tf.getmembers()
    assert len(rows)==75 and not tf.pax_headers
    end = 0
    for m in rows:
        p=PurePosixPath(m.name)
        assert not p.is_absolute() and str(p)==m.name and ".." not in p.parts
        assert m.name in expected_members and m.name not in members
        assert m.isfile() and not m.linkname and not m.pax_headers
        r=expected_members[m.name]
        assert m.mode==r["mode"] and m.size==r["identity"]["bytes"]
        members[m.name]=pinned(tf.extractfile(m).read(),r["identity"])
        end=max(end,m.offset_data+((m.size+511)//512)*512)
    assert len(tar)-end>=1024 and not any(tar[end:])
staged={}
for path,row in cfg["files"].items():
    src=row["source"]
    if src["kind"]=="repository":
        data=transport[path]
    elif src["kind"]=="selected":
        data=members[src["member"]]
    elif src["kind"]=="fixed_text":
        data=(PREP/"inputs"/Path(path).name).read_bytes()
    else:
        assert src["kind"]=="base64"
        e=transport[src["transport"]]
        data=base64.b64decode(e[:-1],validate=True)
        assert base64.b64encode(data)+b"\n"==e
    staged[path]=pinned(data,row["identity"])
assert len(staged)==55

def function_sources(raw):
    s=raw.decode()
    return {n.name:ast.get_source_segment(s,n).encode() for n in ast.parse(s).body if isinstance(n,ast.FunctionDef)}

new=function_sources(observer)
old_specs={
    "original-driver.py.txt":["need","identity","parse_elf","dynamic_dependencies"],
    "original-elf.py.txt":["elf"],
    "original-metadata.py.txt":["metadata","object_record","signature"],
    "original-ownership.py.txt":["owned_child_pids","begin_child_ownership","close_owned_descendants","wrapper_stop_signal"]}
preserved=[]
for filename,names in old_specs.items():
    source=staged["source/"+filename]
    funcs=function_sources(source)
    for name in names:
        assert funcs[name]==new[name], name
        preserved.append(dict(name=name, original_file=filename, original_source=ident(source),
                              function=ident(new[name]), complete_source_equal=True))
assert len(preserved)==12

def read_elf(data):
    assert data[:7]==b"\x7fELF\x02\x01\x01"
    hdr=struct.unpack_from("<16sHHIQQQIHHHHHH",data)
    assert hdr[2]==62 and hdr[8]==64 and hdr[11]==64
    rows=[struct.unpack_from("<IIQQQQIIQQ",data,hdr[6]+64*i) for i in range(hdr[12])]
    def contents(row):
        return b"" if row[1]==8 else data[row[4]:row[4]+row[5]]
    def string(table,n):
        return table[n:table.index(0,n)].decode("ascii")
    names=contents(rows[hdr[13]])
    sections={string(names,r[0]):dict(index=i,row=r,data=contents(r)) for i,r in enumerate(rows)}
    symbols=[]
    if ".symtab" in sections:
        r=sections[".symtab"]["row"]
        names=contents(rows[r[6]])
        for i in range(0,r[5],24):
            n,info,other,section,value,size=struct.unpack_from("<IBBHQQ",data,r[4]+i)
            symbols.append(dict(name=string(names,n),info=info,other=other,section=section,value=value,size=size))
    return dict(header=hdr,sections=sections,symbols=symbols)

objects={}
for path,expected in cfg["objects"].items():
    data=staged["work/"+path]
    pinned(data,expected["identity"])
    obj=read_elf(data)
    assert obj["header"][1]==1
    allocated={n for n,s in obj["sections"].items() if s["row"][2]&2}
    assert allocated<={".multiboot",".text.boot",".text",".rodata.boot",".data",".bss.boot",".bss"}
    objects[path]=obj
assert len(objects)==26
script=staged["work/arch/x86_64/linker.ld"]
assert ident(script)["git_blob"] == plan["source_rules"]["linker_script"]["git_blob"]
(HERE/"linker.ld.txt").write_bytes(script)
saved=json.loads((PREP/"data/saved-input-check-final.json").read_bytes())
assert ident((PREP/"data/saved-input-check-final.json").read_bytes())["git_blob"]=="aac264833115518f13c11bd71b3f26ec1c05bcad"

layout_results=[]
all_equations=[]
for cmd,original,prior in zip(cfg["commands"],plan["commands"],saved["layouts"],strict=True):
    assert cmd["logical_argv"]==original["argv"]
    assert cmd["objects"]==cmd["logical_argv"][12:]
    assert cmd["relocations"]==original["total_declared_input_relocations"]
    assert cmd["variant"]==prior["variant"]
    loc={}
    cursor=0x100000
    expected_sections={}
    for output,names,outer in [
        (".multiboot",(".multiboot",),4),
        (".text",(".text.boot",".text"),16),
        (".rodata",(".rodata.boot",),16),
        (".data",(".data",),4096),
        (".bss",(".bss.boot",".bss"),4096)]:
        cursor=((cursor+outer-1)//outer)*outer
        start=cursor
        for name in names:
            for path in cmd["objects"]:
                if name not in objects[path]["sections"]:
                    continue
                s=objects[path]["sections"][name]
                a=max(1,s["row"][8])
                assert a&(a-1)==0
                cursor=((cursor+a-1)//a)*a
                loc[(path,s["index"])]=cursor
                cursor+=s["row"][5]
        if output==".bss":
            cursor=((cursor+4095)//4096)*4096
        expected_sections[output]=dict(address=start,size=cursor-start)
        assert (start,cursor-start)==(prior["sections"][output]["address"],prior["sections"][output]["size"])
    boundary={"__kernel_start":0x100000,"__bss_start":expected_sections[".bss"]["address"],
              "__bss_end":cursor,"__kernel_end":cursor}
    assert boundary==prior["boundaries"]
    assert cursor<=0x400000 and expected_sections[".bss"]["size"]%4==0
    globals_=dict(boundary)
    for path in cmd["objects"]:
        for s in objects[path]["symbols"]:
            if s["name"] and s["section"] and s["info"]>>4==1:
                assert s["name"] not in globals_
                globals_[s["name"]]=s["value"]+(0 if s["section"]==0xfff1 else loc[(path,s["section"])])
    patched={}
    receipts=[]
    types={}
    for path in cmd["objects"]:
        obj=objects[path]
        for s in obj["sections"].values():
            if s["row"][2]&2 and s["row"][1]!=8:
                patched[(path,s["index"])]=bytearray(s["data"])
        ranges={}
        for sec in obj["sections"].values():
            r=sec["row"]
            assert r[1]!=9
            if r[1]!=4:
                continue
            assert r[9]==24 and len(sec["data"])%24==0
            assert r[6]==obj["sections"][".symtab"]["index"]
            for i in range(0,len(sec["data"]),24):
                off,info,addend=struct.unpack_from("<QQq",sec["data"],i)
                typ=info&0xffffffff
                assert typ in (1,2,4,10)
                width=8 if typ==1 else 4
                sym=obj["symbols"][info>>32]
                address=globals_[sym["name"]] if sym["section"]==0 else sym["value"]+(0 if sym["section"]==0xfff1 else loc[(path,sym["section"])])
                place=loc[(path,r[7])]+off
                value=address+addend-(place if typ in (2,4) else 0)
                encoded=value.to_bytes(width,"little",signed=typ in (2,4))
                target=patched[(path,r[7])]
                assert off+width<=len(target)
                assert all(off+width<=a or b<=off for a,b in ranges.get(r[7],[]))
                ranges.setdefault(r[7],[]).append((off,off+width))
                before=bytes(target[off:off+width])
                target[off:off+width]=encoded
                receipts.append(dict(input=path,section=r[7],offset=off,type=typ,S=address,A=addend,P=place,
                                     value=value,before=before.hex(),after=encoded.hex()))
                types[str(typ)]=types.get(str(typ),0)+1
    assert len(receipts)==cmd["relocations"] and types==prior["relocation_types"]
    hashes={p+"#"+str(i):ident(bytes(v)) for (p,i),v in patched.items()}
    assert hashes==prior["complete_patched_input_sections"]
    all_equations.append(dict(variant=cmd["variant"],equations=receipts))
    layout_results.append(dict(variant=cmd["variant"],objects=len(cmd["objects"]),sections=expected_sections,
                              boundaries=boundary,relocations=len(receipts),relocation_types=types,
                              patched_section_identities=hashes))
assert sum(x["relocations"] for x in layout_results)==2492
meta=b"".join(objects[p]["sections"][".hia.abi"]["data"] for p in cfg["typed_order"])
pinned(meta,cfg["whole_metadata"])
assert len(meta)==5600

dynamic={}
for name,path in [("ld.bfd","tools/ld.bfd")]+[(n,"tools/libs/"+n) for n in cfg["libraries"]]:
    obj=read_elf(staged[path])
    dyn=obj["sections"][".dynamic"]["data"]
    strings=obj["sections"][".dynstr"]["data"]
    needed=[]
    soname=None
    ended=False
    tags=[]
    for pos in range(0,len(dyn),16):
        tag,val=struct.unpack_from("<qQ",dyn,pos)
        tags.append(tag)
        if tag==0:
            ended=True
            continue
        assert not ended
        assert tag not in (15,29,0x7ffffffe,0x7fffffff,0x6ffffefb,0x6ffffefc)
        if tag in (1,14):
            text=strings[val:strings.index(0,val)].decode("ascii")
            if tag==1:
                assert text in cfg["libraries"]
                needed.append(text)
            else:
                assert soname is None
                soname=text
    assert ended
    dynamic[name]=dict(needed=needed,soname=soname)
    assert dynamic[name]==saved["original_dynamic_dependency_data"][name]
    if name!="ld.bfd":
        assert soname==name
reachable=set()
pending=["ld.bfd","ld-linux-x86-64.so.2"]
while pending:
    name=pending.pop()
    if name in reachable:
        continue
    reachable.add(name)
    pending.extend(dynamic[name]["needed"])
report=dict(schema="heptakernel.pmm-offline-independent-saved-data-review.v1",
            status="INDEPENDENT_STATIC_SAVED_DATA_PASS",
            observer=ident(observer),configuration=ident((HERE/"configuration.json").read_bytes()),
            preparer=ident(preparer),saved_input_check=ident((PREP/"data/saved-input-check-final.json").read_bytes()),
            archive_members=75,restored_roles_checked=55,unique_objects=26,
            original_function_equalities=preserved,layouts=layout_results,relocations_checked=2492,
            whole_metadata=ident(meta),tool_dependency_nodes=dynamic,tool_reachable=sorted(reachable),
            unused_preserved_libraries=sorted(set(dynamic)-reachable),
            exact_commands_equal=True,subject_calls=0,compiler_calls=0,linker_calls=0,native_calls=0,guest_calls=0,
            observer_functions_executed=0,actual_linked_images=None,
            limitations=["No new linked image has been produced or validated in this review.",
                         "Exact named symbol and segment verification was reviewed statically, not executed.",
                         "No runtime, boot, IRQ, SMP, or stack proof is established."])
(HERE/"independent-equations.json").write_text(json.dumps(all_equations,sort_keys=True,indent=2)+"\n")
(HERE/"independent-data-review.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n")
print(json.dumps(dict(status=report["status"],report=ident((HERE/"independent-data-review.json").read_bytes()),
                      equations=ident((HERE/"independent-equations.json").read_bytes()),
                      objects=26,relocations=2492,functions=len(preserved),subject_calls=0),sort_keys=True))
