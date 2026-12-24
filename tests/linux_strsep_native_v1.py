#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Ordinary native linked Linux strsep over a bounded capture and cursor."""
from linux_string_native_v1 import (
    C,P,U,CAP,MASK,INVALID,Guard,sha,run,elf_sections,
    ORIGINAL,ORIGINAL_SHA,ORIGINAL_BLOB,COMPILER_SHA,ROOT,
)
from linux_string_write_native_v1 import WriteGuard
from linux_sized_strscpy_native_v1 import locked
from linux_string_move_native_v1 import native,abi_records,link
import argparse
import hashlib
import json
from pathlib import Path
import random
import re
import struct
import subprocess
import tempfile

SOURCE=ROOT/"src/linux_strsep_v1.hepta"
PROVIDER=ROOT/"src/linux_string_set_v1.hepta"
PROVIDER_SHA="d1f2bd315fa2f92ac602d0487deb47917524ac76cd88a0e8085b1b176ceba441"
PROVIDER_OBJ="43a3a256cf20ca1a62a08ad117b9a1a004c95a50809a92d297e9f2564db9f115"
NULL=(1<<32)-1
assert __debug__

def pack(token,next_cursor):
    return (next_cursor<<32)|token

def cbuild(d):
    raw=locked(ORIGINAL,ORIGINAL_SHA,ORIGINAL_BLOB)
    defs=[]
    for op in ("strchr","strpbrk","strsep"):
        at=raw.index("char *"+op+"(")
        end=raw.index("\n}",at)+2
        defs.append(raw[at:end])
    c=d/"original.c"
    c.write_text("#include <stddef.h>\n"+"".join("#define "+op+" original_"+op+"\n"
        for op in ("strchr","strpbrk","strsep"))+"\n".join(defs))
    refs=[];reports=[]
    for opt,signed in (("-O0",True),("-O2",True),("-O2",False)):
        so=d/("original"+str(len(refs))+".so")
        run("cc","-shared","-fPIC","-fno-builtin",opt,
            "-fsigned-char" if signed else "-funsigned-char",str(c),"-o",str(so))
        lib=C.CDLL(str(so))
        f=lib.original_strsep
        f.argtypes=[C.POINTER(P),P]
        f.restype=P
        refs.append(f)
        reports.append({"optimization":opt,"signed_char":signed,"sha256":sha(so.read_bytes())})
    return refs,reports,sha(c.read_bytes())

def hbuild(comp,source,provider,d,pin=True):
    raw=native(comp,source);praw=native(comp,provider)
    if pin:assert sha(provider)==PROVIDER_SHA and sha(praw)==PROVIDER_OBJ
    elf_sections(praw)
    caller=d/"caller.o";p=d/"provider.o"
    caller.write_bytes(raw);p.write_bytes(praw)
    ap=d/"caller.abi"
    run("objcopy","--dump-section",".hia.abi="+str(ap),str(caller),str(d/"caller-abi-readback.o"))
    assert caller.read_bytes()==raw
    records=abi_records(ap.read_bytes(),2)
    assert records==[
        {"kind":2,"name":"native_linux_strsep_v1","parameters":[7,6,1],"result":1,"effects":14},
        {"kind":1,"name":"native_linux_strpbrk_v1","parameters":[6,6],"result":1,"effects":10}]
    reloc=run("readelf","-Wr",str(caller)).decode()
    targets=re.findall(r"R_X86_64_PLT32\s+\w+\s+(native_linux_\w+) - 4",reloc)
    assert targets==["native_linux_strpbrk_v1"]
    assert len(re.findall(r"\bR_X86_64_\w+",reloc))==1
    missing=subprocess.run(["ld","-shared","--no-undefined",str(caller),"-o",str(d/"missing.so")],
                           stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=20)
    assert missing.returncode and b"native_linux_strpbrk_v1" in missing.stderr
    so=link(d,[caller,p],"strsep-linked.so")
    lib=C.CDLL(str(so))
    f=lib.native_linux_strsep_v1
    f.argtypes=[P,U,P,U,U]
    f.restype=U
    return f,{"caller_object_sha256":sha(raw),"caller_object_bytes":len(raw),"provider_object_sha256":sha(praw),
              "linked_sha256":sha(so.read_bytes()),"abi":records,"import_relocation_targets":targets,
              "linked_relocations":0,"duplicate_native_build_byte_identical":True}

def model(data,delimiter,cursor):
    if cursor==NULL:return pack(NULL,NULL),data
    if len(data)>CAP or cursor>=len(data):return INVALID,data
    end=data.find(b"\0",cursor)
    if end<0:return INVALID,data
    if end==cursor:return pack(cursor,NULL),data
    de=delimiter[:4096].find(b"\0")
    if de<0:return INVALID,data
    members=set(delimiter[:de])
    at=next((i for i in range(cursor,end) if data[i] in members),-1)
    if at<0:return pack(cursor,NULL),data
    return pack(cursor,at+1),data[:at]+b"\0"+data[at+1:]

def sequence(fn,refs,data,delimiter,start,end,pad):
    sg=Guard(delimiter,not end,pad)
    dg=WriteGuard(data,end,pad)
    rg=[WriteGuard(data,end,pad) for _ in refs]
    cursors=[P(None if start==NULL else g.pointer+start) for g in rg]
    cursor=start;state=data;steps=0;null_calls=0;matches=0;empty_tokens=0;stream=hashlib.sha256()
    try:
        while True:
            rc,want=model(state,delimiter,cursor)
            assert rc!=INVALID
            actual=fn(dg.pointer,len(data),sg.pointer,len(delimiter),cursor)
            assert actual==rc
            dg.check(want)
            token,next_cursor=rc&NULL,rc>>32
            for ref,g,p in zip(refs,rg,cursors):
                result=ref(C.byref(p),sg.pointer)
                observed_token=result-g.pointer if result else NULL
                observed_next=p.value-g.pointer if p.value else NULL
                assert pack(observed_token,observed_next)==rc
                g.check(want)
            stream.update(struct.pack("<Q",rc));stream.update(want)
            steps+=1
            if token==NULL:
                null_calls+=1
            else:
                if next_cursor!=NULL:matches+=1
                if want[token]==0:empty_tokens+=1
            state=want;cursor=next_cursor
            if token==NULL:
                break
            assert steps<=len(data)+2
        return steps,null_calls,matches,empty_tokens,stream.digest()
    finally:
        dg.close();sg.close()
        for g in rg:g.close()

def corpus():
    for x in range(256):
        for y in range(256):
            yield bytes([x,x,0,y]),bytes([y,0,x]),0,True,0
    rng=random.Random(2426124)
    for data in (b"\0",b",\0",b",,\0",b",a,,b,\0",b"abc\0",b"abc\0tail",
                 b"a:b:c\0",b":a:\0",b"\xff\x80\xff\0"):
        for delim in (b"\0",b",\0",b":\0",b",:\0",b"abc\0",b"\xff\x80\0"):
            for end in (True,False):
                yield data,delim,0,end,0
    for size in (127,128,129,4095,4096,4097,65535,65536):
        data=b"a"*(size-2)+b",\0"
        yield data,b",\0",0,True,0
        yield data,b",\0",size-2,False,0
    for i in range(1000):
        n=rng.randrange(65)
        data=rng.randbytes(n)+b"\0"+rng.randbytes(i%7)
        delim=rng.randbytes(rng.randrange(9))+b"\0"
        yield data,delim,rng.randrange(n+1),bool(i&1),i%8

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("--compiler",required=True,type=Path)
    ap.add_argument("--report",required=True,type=Path)
    args=ap.parse_args()
    comp=args.compiler.resolve()
    assert sha(comp.read_bytes())==COMPILER_SHA
    source=SOURCE.read_bytes();provider=PROVIDER.read_bytes()
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp)
        fn,build=hbuild(comp,source,provider,d)
        refs,reports,csha=cbuild(d)
        sequences=steps=null_calls=matches=empty_tokens=0
        stream=hashlib.sha256()
        for row in corpus():
            ss,nn,mm,ee,dd=sequence(fn,refs,*row)
            sequences+=1;steps+=ss;null_calls+=nn;matches+=mm;empty_tokens+=ee
            stream.update(dd)
        # Null cursor must not read either buffer. A live cursor pointing to
        # an empty C string must not access its delimiter, exactly like C.
        g=Guard(b"",True);empty=WriteGuard(b"\0",True)
        try:
            p=g.base
            assert fn(p,0,p,0,NULL)==pack(NULL,NULL)
            for ref in refs:
                state=P(None)
                assert ref(C.byref(state),p) is None and state.value is None
            assert fn(empty.pointer,1,p,0,0)==pack(0,NULL)
            empty.check(empty.data)
            for ref in refs:
                state=P(empty.pointer)
                assert ref(C.byref(state),p)==empty.pointer and state.value is None
            empty.check(empty.data)
        finally:g.close();empty.close()
        bad=0
        for data,delim,cursor in ((b"",b",\0",0),(b"abc",b",\0",0),(b"a\0",b",",0),
                                  (b"a\0",b",\0",2),(b"a\0",b",\0",MASK),
                                  (b"a"*CAP+b"\0",b",\0",0),(b"a\0",b","*4096,0)):
            dg=WriteGuard(data,True);sg=Guard(delim,True)
            try:
                assert fn(dg.pointer,len(data),sg.pointer,len(delim),cursor)==INVALID
                dg.check(data);bad+=1
            finally:dg.close();sg.close()
        old=b"i_match_stop:bool = bool.and(i_not_span,i_member)"
        assert provider.count(old)==1
        bad_provider=provider.replace(old,b"i_match_stop:bool = bool.and(i_not_span,i_not_member)")
        neg=d/"provider-negative";neg.mkdir()
        mf,mb=hbuild(comp,source,bad_provider,neg,False)
        assert mb["caller_object_sha256"]==build["caller_object_sha256"]
        assert mb["provider_object_sha256"]!=build["provider_object_sha256"]
        dg=WriteGuard(b"a,b\0",True);sg=Guard(b",\0",True)
        try:
            wrong=mf(dg.pointer,4,sg.pointer,2,0)
            rc,want=model(dg.data,sg.data,0)
            assert wrong!=rc
            assert wrong==pack(0,1) and rc==pack(0,2)
            dg.check(b"\0,b\0")
            for ref in refs:
                rd=WriteGuard(dg.data,True);state=P(rd.pointer)
                try:
                    assert ref(C.byref(state),sg.pointer)==rd.pointer
                    assert state.value==rd.pointer+2
                    rd.check(want)
                finally:rd.close()
        finally:dg.close();sg.close()
        report={"status":"PASS","full_linux_acceptance":"HOLD","scope":"ordinary native single-capture strsep linked strpbrk",
                "source_sha256":sha(source),"compiler_sha256":COMPILER_SHA,"provider_source_sha256":sha(provider),
                "original_sha256":ORIGINAL_SHA,"original_function_extraction_sha256":csha,
                "original_references":reports,"build":build,"sequence_rows":sequences,"valid_steps":steps,
                "all_byte_pairs_sequence_rows":65536,"original_c_comparisons":steps*len(refs),
                "null_cursor_steps":null_calls,"matched_delimiter_steps":matches,"empty_token_steps":empty_tokens,
                "invalid_unchanged_rows":bad,"original_no_access_precedence_rows":2,
                "result_stream_sha256":stream.hexdigest(),"guard_pages_and_exact_destination_with_canaries":True,
                "missing_provider_link_rejected":True,"compiled_wrong_provider_rejected":True,
                "wrong_provider_object_sha256":mb["provider_object_sha256"]}
        args.report.write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
        print(json.dumps(report,sort_keys=True))

if __name__=="__main__":
    main()
