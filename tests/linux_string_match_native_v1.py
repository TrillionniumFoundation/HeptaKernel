#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Ordinary Linux match_string and __sysfs_match_string descriptor adapter."""
from linux_string_native_v1 import C,P,U,MASK,INVALID,Guard,sha,run,extract,ROOT,ORIGINAL as STRING_ORIGINAL,ORIGINAL_SHA as STRING_SHA,ORIGINAL_BLOB as STRING_BLOB
from linux_sized_strscpy_native_v1 import locked
from linux_string_move_native_v1 import native,abi_records,link
from linux_string_helpers_native_v1 import ORIGINAL,ORIGINAL_SHA,ORIGINAL_BLOB,COMPILER_SHA
import argparse
import hashlib
import json
from pathlib import Path
import random
import re
import struct
import subprocess
import tempfile

SOURCE=ROOT/"src/linux_string_match_v1.hepta"
V2=ROOT/"compatibility/native-linux-ordinary-lib-graph-v2.json"
HELPER_REPORT=ROOT/"validation/native-linux-string-helpers-v1-20261224/report.json"
CAP=4095;EINVALID=(-22)&MASK
OPS=("match_string","sysfs_match_string")
assert __debug__

def providers():
    rows={x["module"]:x for x in json.loads(V2.read_text())["selected_modules"]}
    helper=json.loads(HELPER_REPORT.read_text())
    paths=("linux_string_compare_ctype_link_v2","linux_string_search_ctype_link_v2","linux_string_cstr_v1","linux_ctype_v1","linux_string_v1","linux_string_helpers_v1")
    result=[]
    for name in paths:
        row=rows[name] if name!="linux_string_helpers_v1" else {
            "source_sha256":helper["source_sha256"],"object_sha256":helper["build"]["caller_object_sha256"]}
        source=(ROOT/"src"/(name+".hepta")).read_bytes()
        assert sha(source)==row["source_sha256"]
        result.append((name,source,row["object_sha256"]))
    return result

def cbuild(d):
    raw=locked(ORIGINAL,ORIGINAL_SHA,ORIGINAL_BLOB)
    strings=locked(STRING_ORIGINAL,STRING_SHA,STRING_BLOB)
    defs=[extract(strings,"strcmp")]
    for op,sig in (("sysfs_streq","bool "),("match_string","int "),("__sysfs_match_string","int ")):
        at=raw.index(sig+op+"(");end=raw.index("\n}",at)+2;defs.append(raw[at:end])
    c=d/"original.c"
    c.write_text("#include <stddef.h>\n#include <stdbool.h>\n#include <errno.h>\n"+
                 "#define strcmp original_strcmp\n#define sysfs_streq original_sysfs_streq\n"
                 "#define match_string original_match_string\n#define __sysfs_match_string original_sysfs_match_string\n"+
                 "\n".join(defs))
    refs=[];reports=[]
    for opt,signed in (("-O0",True),("-O2",True),("-O2",False)):
        so=d/("original"+str(len(refs))+".so")
        run("cc","-shared","-fPIC","-fno-builtin",opt,"-fsigned-char" if signed else "-funsigned-char",str(c),"-o",str(so))
        lib=C.CDLL(str(so));fns={}
        for op in OPS:
            f=getattr(lib,"original_"+op);f.argtypes=[P,C.c_size_t,P];f.restype=C.c_int;fns[op]=f
        refs.append(fns);reports.append({"optimization":opt,"signed_char":signed,"sha256":sha(so.read_bytes())})
    return refs,reports,sha(c.read_bytes())

def hbuild(comp,source,p_roster,d,mutant=None):
    caller_raw=native(comp,source)
    all_rows=[];exports={};edges=[];paths=[]
    sources=[("linux_string_match_v1",source,None),*p_roster]
    for name,src,pin in sources:
        if mutant and name==mutant[0]:src=mutant[1];pin=None
        raw=native(comp,src)
        if pin:assert sha(raw)==pin
        obj=d/(name+".o");obj.write_bytes(raw);paths.append(obj)
        abi=d/(name+".abi")
        run("objcopy","--dump-section",".hia.abi="+str(abi),str(obj),str(d/(name+".abi-readback.o")))
        assert obj.read_bytes()==raw
        ab=abi.read_bytes();records=abi_records(ab,struct.unpack_from("<Q",ab,16)[0])
        imports={}
        for r in records:
            sym=r["name"];sig=(r["parameters"],r["result"],r["effects"])
            if r["kind"]==2:
                assert sym not in exports;exports[sym]=(name,sig)
            else:
                assert r["kind"]==1;imports[sym]=sig
        text=run("readelf","-Wr",str(obj)).decode()
        targets=re.findall(r"R_X86_64_PLT32\s+\w+\s+(native_linux_\w+) - 4",text)
        assert len(targets)==len(re.findall(r"\bR_X86_64_\w+",text)) and set(targets)==set(imports)
        for t in targets:edges.append((name,t,imports[t]))
        all_rows.append({"module":name,"source_sha256":sha(src),"object_sha256":sha(raw),"object_bytes":len(raw),
                         "abi":records,"import_relocation_targets":targets})
    assert all_rows[0]["object_sha256"]==sha(caller_raw)
    assert all_rows[0]["abi"]==[
        {"kind":2,"name":"native_linux_match_string_v1","parameters":[6,6,6],"result":1,"effects":10},
        {"kind":2,"name":"native_linux_sysfs_match_string_v1","parameters":[6,6,6],"result":1,"effects":10},
        {"kind":1,"name":"native_linux_strcmp_v1","parameters":[6,6],"result":1,"effects":10},
        {"kind":1,"name":"native_linux_sysfs_streq_v1","parameters":[6,6],"result":1,"effects":10}]
    assert sorted(all_rows[0]["import_relocation_targets"])==["native_linux_strcmp_v1","native_linux_sysfs_streq_v1"]
    for consumer,sym,sig in edges:assert exports[sym][1]==sig
    missing=[]
    if mutant is None:
        for name in sorted({exports[sym][0] for _,sym,_ in edges}):
            r=subprocess.run(["ld","-shared","--no-undefined",*(str(p) for p in paths if p.stem!=name),"-o",str(d/"missing.so")],
                             stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=20)
            assert r.returncode;missing.append(name)
    so=link(d,paths,"match.so")
    assert {line.split()[-1] for line in run("nm","-D","--defined-only",str(so)).decode().splitlines()}==set(exports)
    lib=C.CDLL(str(so));fns={}
    for op in OPS:
        f=getattr(lib,"native_linux_"+op+"_v1");f.argtypes=[P,U,P,U,P,U];f.restype=U;fns[op]=f
    return fns,{"caller_object_sha256":sha(caller_raw),"caller_object_bytes":len(caller_raw),"modules":all_rows,
                "native_import_relocations":len(edges),"unique_exports":len(exports),"linked_sha256":sha(so.read_bytes()),
                "linked_relocations":0,"duplicate_native_build_byte_identical":True,"missing_provider_modules_rejected":missing}

def encode(items,n):
    data=bytearray();records=[]
    for item in items:
        if item is None:records.append((MASK,0))
        else:
            offset=len(data);data.extend(item);records.append((offset,len(item)))
    table=struct.pack("<Q",n)+b"".join(struct.pack("<QQ",*r) for r in records)
    return table,bytes(data),records

def model(table,data,query,sysfs):
    if len(table)<8:return INVALID
    n=struct.unpack_from("<Q",table)[0]
    for i in range(min(n,CAP)):
        pos=8+16*i
        if pos+16>len(table):return INVALID
        offset,length=struct.unpack_from("<QQ",table,pos)
        if offset==MASK:return EINVALID
        if len(data)>65536 or offset>len(data) or length>len(data)-offset:return INVALID
        item=data[offset:offset+length]
        end=item.find(b"\0")
        qend=query[:65536].find(b"\0")
        if end<0 or qend<0:return INVALID
        a=item[:end];b=query[:qend]
        if a==b or (sysfs and (a+b"\n"==b or a==b+b"\n")):return i
    return EINVALID if n<=CAP else INVALID

def check(fns,refs,op,table,data,records,query,n,end):
    tg=Guard(table,end);sg=Guard(data,not end);qg=Guard(query,end)
    # C pointer array is an independent ordinary guard-backed structure,
    # not the HIA descriptor serialization. Every non-NULL pointer points
    # inside the actual authorized synthetic string capture.
    pointers=[0 if a==MASK else sg.pointer+a for a,_ in records]
    array=Guard(b"".join(struct.pack("<Q",p) for p in pointers),True)
    try:
        want=model(table,data,query,op=="sysfs_match_string");assert want!=INVALID
        got=fns[op](tg.pointer,len(table),sg.pointer,len(data),qg.pointer,len(query))
        assert got==want,(op,n,len(records),query[:12].hex(),got,want)
        assert all((r[op](array.pointer,n,qg.pointer)&MASK)==want for r in refs)
        return got
    finally:tg.close();sg.close();qg.close();array.close()

def corpus():
    for x in range(256):
        for y in range(256):
            items=[bytes([x,0]),None,b"ignored\0"]
            query=bytes([y,0])
            table,data,records=encode(items,MASK)
            for op in OPS:yield op,table,data,records,query,MASK,True
    samples=(b"\0",b"a\0",b"a\n\0",b"a\n\n\0",b"abc\0",b"\n\0",b"\xff\0")
    for query in samples:
        for items in ([None],[b"x\0",None,query],[query,b"other\0",query,None],
                      [b"a\0",b"a\n\0",b"a\n\n\0",None],list(samples)):
            for n in sorted({0,1,len(items),MASK}):
                if n==MASK and None not in items:continue
                table,data,records=encode(items,n)
                for op in OPS:yield op,table,data,records,query,n,True
    # Read-only overlapping/alias captures: both entries borrow the same
    # underlying C string, one beginning inside the other.
    records=[(0,4),(1,3),(1,3),(MASK,0)]
    data=b"foo\0"
    table=struct.pack("<Q",MASK)+b"".join(struct.pack("<QQ",*r) for r in records)
    for op in OPS:yield op,table,data,records,b"oo\0",MASK,True
    rng=random.Random(24122512)
    for i in range(1000):
        items=[rng.randbytes(rng.randrange(12))+b"\0" for _ in range(rng.randrange(17))]
        if i%3==0 and items:query=items[rng.randrange(len(items))]
        else:query=rng.randbytes(rng.randrange(12))+b"\0"
        if i%4==0:items.insert(rng.randrange(len(items)+1),None)
        n=MASK if None in items and i%4==0 else rng.randrange(len(items)+1)
        table,data,records=encode(items,n)
        yield OPS[i%2],table,data,records,query,n,bool(i%2)
    # Last admitted descriptor and exact capacity exhaustion.
    records=[(0,2)]*(CAP-1)+[(2,2)]
    data=b"a\0b\0"
    table=struct.pack("<Q",CAP)+b"".join(struct.pack("<QQ",*r) for r in records)
    for op in OPS:
        yield op,table,data,records,b"b\0",CAP,True
        yield op,table,data,records,b"c\0",CAP,True
    records=[(0,2)]*(CAP-1)+[(MASK,0)]
    table=struct.pack("<Q",MASK)+b"".join(struct.pack("<QQ",*r) for r in records)
    for op in OPS:yield op,table,data,records,b"c\0",MASK,True

def main():
    ap=argparse.ArgumentParser();ap.add_argument("--compiler",required=True,type=Path);ap.add_argument("--report",required=True,type=Path)
    args=ap.parse_args();comp=args.compiler.resolve();assert sha(comp.read_bytes())==COMPILER_SHA
    source=SOURCE.read_bytes();p_roster=providers()
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);fns,build=hbuild(comp,source,p_roster,d);refs,reports,csha=cbuild(d)
        counts={op:0 for op in OPS};stream=hashlib.sha256()
        for row in corpus():
            v=check(fns,refs,*row);counts[row[0]]+=1;stream.update(struct.pack("<Q",v))
        guard=Guard(b"",True);empty_table=Guard(struct.pack("<Q",0),True);null_table=Guard(struct.pack("<QQQ",MASK,MASK,0),True)
        null_array=Guard(struct.pack("<Q",0),True)
        no_access=0
        try:
            p=guard.base
            for op in OPS:
                assert fns[op](empty_table.pointer,8,p,0,p,0)==EINVALID
                assert all(r[op](p,0,p)&MASK==EINVALID for r in refs)
                no_access+=1
                assert fns[op](null_table.pointer,24,p,0,p,0)==EINVALID
                assert all(r[op](null_array.pointer,MASK,p)&MASK==EINVALID for r in refs)
                no_access+=1
        finally:guard.close();empty_table.close();null_table.close();null_array.close()
        invalid=0
        for table,data,query in (
            (b"",b"",b"a\0"),(struct.pack("<Q",1),b"a\0",b"a\0"),
            (struct.pack("<QQQ",1,3,1),b"a\0",b"a\0"),
            (struct.pack("<QQQ",1,0,MASK),b"a\0",b"a\0"),
            (struct.pack("<QQQ",1,0,1),b"a\0",b"a\0"),
            (struct.pack("<QQQ",1,0,2),b"a\0",b"a"),
            (struct.pack("<QQQ",1,0,2),b"a\0"+b"a"*65535,b"a\0"),
            (struct.pack("<Q",CAP+1)+struct.pack("<QQ",0,2)*CAP,b"a\0",b"b\0")):
            tg=Guard(table,True);sg=Guard(data,True);qg=Guard(query,True)
            try:
                for op in OPS:
                    assert fns[op](tg.pointer,len(table),sg.pointer,len(data),qg.pointer,len(query))==INVALID
                    invalid+=1
            finally:tg.close();sg.close();qg.close()
        # An actual first match stops before a later malformed descriptor.
        early=0
        table=struct.pack("<QQQQQ",2,0,2,MASK-1,MASK);data=b"a\0";query=b"a\0"
        tg=Guard(table,True);sg=Guard(data,True);qg=Guard(query,True)
        try:
            for op in OPS:
                assert fns[op](tg.pointer,len(table),sg.pointer,len(data),qg.pointer,len(query))==0
                early+=1
        finally:tg.close();sg.close();qg.close()
        # An actual caller linked to an incorrect strcmp provider omitting
        # the terminating-position compare fails the original array match.
        cmpname="linux_string_compare_ctype_link_v2"
        cmp=next(src for name,src,_ in p_roster if name==cmpname)
        needle=b'o_one:u64 = const() {"value":1}'
        assert cmp.count(needle)==1
        bad_cmp=cmp.replace(needle,b'o_one:u64 = const() {"value":0}')
        neg=d/"strcmp-negative";neg.mkdir();mf,mb=hbuild(comp,source,p_roster,neg,(cmpname,bad_cmp))
        assert mb["caller_object_sha256"]==build["caller_object_sha256"]
        table,data,records=encode([b"a\0",None],MASK);query=b"ab\0"
        tg=Guard(table,True);sg=Guard(data,True);qg=Guard(query,True)
        array=Guard(struct.pack("<QQ",sg.pointer,0),True)
        try:
            assert mf["match_string"](tg.pointer,len(table),sg.pointer,len(data),qg.pointer,len(query))==0
            assert all(r["match_string"](array.pointer,MASK,qg.pointer)&MASK==EINVALID for r in refs)
        finally:tg.close();sg.close();qg.close();array.close()
        # Wrong sysfs newline decision propagates through actual provider,
        # with unchanged match caller identity.
        helpername="linux_string_helpers_v1"
        helper=next(src for name,src,_ in p_roster if name==helpername)
        old=b"n_match:bool = compare.eq(n_byte,n_newline)"
        assert helper.count(old)==1
        bad_helper=helper.replace(old,b"n_match:bool = compare.ne(n_byte,n_newline)")
        neg2=d/"sysfs-negative";neg2.mkdir();mf2,mb2=hbuild(comp,source,p_roster,neg2,(helpername,bad_helper))
        assert mb2["caller_object_sha256"]==build["caller_object_sha256"]
        table,data,records=encode([b"a\n\0",None],MASK);query=b"a\0"
        tg=Guard(table,True);sg=Guard(data,True);qg=Guard(query,True);array=Guard(struct.pack("<QQ",sg.pointer,0),True)
        try:
            assert mf2["sysfs_match_string"](tg.pointer,len(table),sg.pointer,len(data),qg.pointer,len(query))==EINVALID
            assert all(r["sysfs_match_string"](array.pointer,MASK,qg.pointer)==0 for r in refs)
        finally:tg.close();sg.close();qg.close();array.close()
        report={"status":"PASS","full_linux_acceptance":"HOLD","scope":"ordinary descriptor-capture match_string and __sysfs_match_string",
                "source_sha256":sha(source),"compiler_sha256":COMPILER_SHA,"original_sha256":ORIGINAL_SHA,
                "original_function_extraction_sha256":csha,"original_references":reports,"build":build,
                "valid_rows_by_export":counts,"valid_rows":sum(counts.values()),"original_c_comparisons":sum(counts.values())*len(refs),
                "all_ordered_byte_pairs_per_export":65536,"invalid_descriptor_guard_rows":invalid,
                "original_no_access_precedence_rows":no_access,"early_match_ignores_later_bad_descriptor_rows":early,
                "result_stream_sha256":stream.hexdigest(),"guard_pages_and_readonly_captures":True,
                "compiled_wrong_strcmp_provider_rejected":True,"compiled_wrong_sysfs_provider_rejected":True,
                "wrong_strcmp_provider_sha256":next(x["object_sha256"] for x in mb["modules"] if x["module"]==cmpname),
                "wrong_sysfs_provider_sha256":next(x["object_sha256"] for x in mb2["modules"] if x["module"]==helpername)}
        args.report.write_text(json.dumps(report,indent=2,sort_keys=True)+"\n");print(json.dumps(report,sort_keys=True))

if __name__=="__main__":
    main()
