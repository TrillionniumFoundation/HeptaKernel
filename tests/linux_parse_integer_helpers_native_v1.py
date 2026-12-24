#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pinned ordinary text conversion internals; only caller-owned byte views."""
from linux_string_native_v1 import C,P,U,MASK,INVALID,Guard,sha,ROOT,COMPILER_SHA
from linux_string_write_native_v1 import WriteGuard
from linux_string_move_native_v1 import native
from linux_ordinary_graph_builder_v2 import build_graph
from linux_match_token_native_v1 import cbuild,KSTR_SHA,KSTR_BLOB,KSTR_H_SHA,KSTR_H_BLOB
from pathlib import Path
import argparse,hashlib,json,random,struct,tempfile
assert __debug__
NAME="linux_parse_integer_helpers_v1"
SRC=ROOT/"src"/(NAME+".hepta")
HEX=ROOT/"src/linux_hex_digit_v1.hepta"
def digit(x):
    return b"0123456789abcdef".find(bytes([x]).lower()) if x<128 else -1
def radix(data,at,base):
    if base not in (0,16):return at,base
    if data[at]!=48:return at,base or 10
    if data[at+1] not in b"xX":return at,base or 8
    if base==16 or digit(data[at+2])>=0:return at+2,16
    return at,8
def limit(data,base,n,init):
    val=init;over=False
    for i in range(n):
        if i>=len(data):return INVALID,init
        d=digit(data[i])
        if not 0<=d<base:return i|(0x80000000 if over else 0),val
        val=val*base+d
        if val>MASK:val=MASK;over=True
    return n|(0x80000000 if over else 0),val
def pack(x):return x.to_bytes(8,"little")
def graph(comp,d,mutate=False):
    pins={r["module"]:r for r in json.loads((ROOT/"compatibility/native-linux-ordinary-lib-graph-v7.json").read_text())["selected_modules"]}
    a=SRC.read_bytes();h=HEX.read_bytes();pin=pins["linux_hex_digit_v1"]
    rows=[{"module":NAME,"source":a,"source_sha256":sha(a),"object_sha256":sha(native(comp,a))},
          dict(pin,source=h)]
    mutations={NAME:a.replace(b'f_flag:u64 = const() {"value":2147483648}',b'f_flag:u64 = const() {"value":1073741824}')} if mutate else None
    return build_graph(comp,rows,d,4,2,mutations)
def cref(d):
    _,reports,csha=cbuild(d);fns=[]
    for i in range(3):
        lib=C.CDLL(str(d/f"ref{i}.so"))
        fix=lib._parse_integer_fixup_radix;fix.argtypes=[P,P];fix.restype=P
        lim=lib._parse_integer_limit;lim.argtypes=[P,C.c_uint,P,U,U];lim.restype=C.c_uint
        fns.append((fix,lim))
    return fns,reports,csha
def run(comp,out):
    assert sha(comp.read_bytes())==COMPILER_SHA
    rng=random.Random(24122489);counts={"fixup":0,"token":0,"limit":0,"original_comparisons":0,"original_noaccess":0,"adapter_rejections":0,"overflow_rows":0};digest=hashlib.sha256()
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);gdir=d/"graph";gdir.mkdir();cdir=d/"c";cdir.mkdir()
        f,greport=graph(comp,gdir);refs,creports,csha=cref(cdir)
        fix=f["native_linux_parse_integer_fixup_radix_v1"];token=f["native_linux_parse_radix_token_v1"];lim=f["native_linux_parse_integer_limit_v1"]
        def radrow(data,base,at=0,dead=False):
            wantoff,wantbase=radix(data,at,base)
            a=Guard(data,True);old=base.to_bytes(4,"little")+b"tail-tail";b=WriteGuard(old,False)
            try:
                ptr=a.base if dead else a.pointer;assert not dead or base not in (0,16)
                got=token(ptr,len(data),at,base);assert got==wantoff<<32|wantbase,(data,base,at,got,wantoff,wantbase)
                counts["token"]+=1;digest.update(pack(got))
                for r,_ in refs:
                    orig=C.c_uint(base);assert r(ptr+at,C.byref(orig))-(ptr)==wantoff and orig.value==wantbase
                    counts["original_comparisons"]+=1
                if at==0:
                    got=fix(ptr,len(data),b.pointer,len(old));assert got==wantoff
                    b.check(wantbase.to_bytes(4,"little")+old[4:]);counts["fixup"]+=1;digest.update(pack(got)+wantbase.to_bytes(4,"little"))
                    for r,_ in refs:
                        orig=C.c_uint(base);assert r(ptr,C.byref(orig))-ptr==wantoff and orig.value==wantbase
                        counts["original_comparisons"]+=1
                if dead:counts["original_noaccess"]+=2
            finally:a.close();b.close()
        for base in (0,1,2,8,10,16,17,0xffffffff):
            for c in range(256):
                for data in (bytes([c,0,0]),b"0"+bytes([c])+b"f",b"0x"+bytes([c])+b"\0"):
                    radrow(data,base)
            for data in (b"p0xF",b"p0X?",b"pZ",b"p0\0",b"p0x\0"):
                radrow(data,base,1)
            if base not in (0,16):radrow(b"",base,dead=True)
        radrow(b"0x",16);radrow(b"0X",16)
        def limrow(data,base,n,init,dead=False):
            want,val=limit(data,base,n,init);assert want!=INVALID
            a=Guard(data,True);old=b"\x55"*16;b=WriteGuard(old,False)
            try:
                got=lim(a.base if dead else a.pointer,len(data),b.pointer,len(old),(n<<32)|base,init)
                assert got==want,(data[:30],base,n,init,got,want)
                b.check(pack(val)+old[8:])
                for _,r in refs:
                    result=C.c_uint64(0x5555555555555555);rc=r(a.base if dead else a.pointer,base,C.byref(result),n,init)
                    assert (rc,result.value)==(want,val),(data[:30],base,n,init,rc,result.value,want,val)
                    counts["original_comparisons"]+=1
                counts["limit"]+=1;counts["overflow_rows"]+=bool(want&0x80000000);counts["original_noaccess"]+=dead
                digest.update(pack(got)+pack(val))
            finally:a.close();b.close()
        for base in range(17):
            for c in range(256):
                for init in (0,MASK, (1<<60)-1):
                    limrow(bytes([c,0]),base,2,init)
            for init in (0,1,MASK):
                limrow(b"",base,0,init,True)
            for x in (MASK//max(base,1), max(0,MASK//max(base,1)-1)):
                for data in (b"0",b"1",b"f",b"0000000000000000000?",b"ffffffffffffffffffff?"):
                    limrow(data,base,len(data),x)
        for _ in range(2500):
            n=rng.randrange(1,65);data=rng.choices(b"0123456789abcdefABCDEF_\x80\xff",k=n)
            limrow(bytes(data),rng.randrange(17),rng.randrange(n+1),rng.getrandbits(64))
        for base in (1,2,10,16):limrow(b"0"*65536,base,65536,MASK)
        for data,base in ((b"",0),(b"0",0),(b"0x",0),(b"0",16)):
            a=Guard(data,True);old=base.to_bytes(4,"little");b=WriteGuard(old,True)
            try:
                assert fix(a.pointer,len(data),b.pointer,4)==INVALID;b.check(old)
                assert token(a.pointer,len(data),0,base)==INVALID;counts["adapter_rejections"]+=2
            finally:a.close();b.close()
        a=Guard(b"1",True);old=b"x"*8;b=WriteGuard(old,True)
        try:
            for length,base,n in ((0,10,1),(1,10,2),(1,17,1),(1,10,65537)):
                assert lim(a.pointer,length,b.pointer,8,n<<32|base,0)==INVALID;b.check(old);counts["adapter_rejections"]+=1
            assert lim(a.pointer,1,b.pointer,7,1<<32|10,0)==INVALID;b.check(old);counts["adapter_rejections"]+=1
        finally:a.close();b.close()
        md=d/"mutant";md.mkdir();mf,mgraph=graph(comp,md,True);mut=mf["native_linux_parse_integer_limit_v1"];a=Guard(b"1",True);b=WriteGuard(b"x"*8,True)
        try:
            got=mut(a.pointer,1,b.pointer,8,1<<32|10,MASK)
            assert got==0x40000001 and got!=0x80000001;b.check(pack(MASK))
        finally:a.close();b.close()
        assert greport["modules"][1]["object_sha256"]==mgraph["modules"][1]["object_sha256"]
    report={"status":"PASS","scope":"ordinary caller-owned nonnegative integer text and original radix pointer operations; no actual configuration, kernel integration or production replacement","linux_commit":"7595a62d45ee1a2297eafa5f2ef5d0a45142d84d","original_blobs":{"lib/kstrtox.c":{"git_blob":KSTR_BLOB,"sha256":KSTR_SHA},"lib/kstrtox.h":{"git_blob":KSTR_H_BLOB,"sha256":KSTR_H_SHA}},"compiler_sha256":COMPILER_SHA,"source_sha256":sha(SRC.read_bytes()),"counts":counts,"result_stream_sha256":digest.hexdigest(),"graph":greport,"original_tu_sha256":csha,"original_builds":creports,"compiled_negative":{"expected":0x80000001,"observed":got,"unchanged_hex_provider":True,"mutant_graph_sha256":mgraph["linked_sha256"]},"full_linux":"HOLD","production_replacements":0}
    out.write_text(json.dumps(report,indent=2,sort_keys=True)+"\n");print(json.dumps(counts,sort_keys=True))
if __name__=="__main__":
    p=argparse.ArgumentParser();p.add_argument("compiler",type=Path);p.add_argument("output",type=Path);a=p.parse_args();run(a.compiler.resolve(),a.output)
