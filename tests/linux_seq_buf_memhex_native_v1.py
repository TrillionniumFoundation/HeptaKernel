#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pinned ordinary seq-buffer hex chunk formatting, exact partial writes."""
from linux_string_native_v1 import C,P,U,MASK,INVALID,Guard,ROOT,COMPILER_SHA,sha,run
from linux_string_write_native_v1 import WriteGuard
from linux_sized_strscpy_native_v1 import locked
from linux_ordinary_graph_builder_v2 import build_graph
from linux_string_move_native_v1 import native
import linux_seq_buf_append_native_v1 as append
import linux_hex_native_v1 as hexlib
import linux_hex_nibble_pack_native_v1 as nibble
import argparse,json,hashlib,struct,tempfile,random,re
from pathlib import Path
assert __debug__
SRC=ROOT/"src/linux_seq_buf_memhex_v1.hepta";ST=append.State
def cbuild(d):
    append.cbuild(d);raw=locked(append.BASE/"lib/seq_buf.c",*append.LOCK["lib/seq_buf.c"]);head=locked(append.BASE/"include/linux/seq_buf.h",*append.LOCK["include/linux/seq_buf.h"])
    hx=locked(hexlib.ORIGINAL,hexlib.ORIGINAL_SHA,hexlib.ORIGINAL_BLOB);hh=locked(hexlib.HEADER,hexlib.HEADER_SHA,hexlib.HEADER_BLOB)
    table=re.search(r'^const char hex_asc\[\] = "[^"]+";',hx,re.M).group()
    macros="\n".join(re.search(r"^#define "+n+r"\(.*?\)[^\n]+",hh,re.M).group() for n in ("hex_asc_lo","hex_asc_hi"))
    caps="\n".join(re.search(r"^#define "+n+r"\s+[^\n]+",raw,re.M).group() for n in ("MAX_MEMHEX_BYTES","HEX_CHARS"))
    h=re.search(r"static inline bool\nseq_buf_has_overflowed\(.*?\n\}",head,re.S).group()
    at=raw.index("int seq_buf_putmem_hex(");body=raw[at:raw.index("\n}",at)+2]
    p=d/"original.c";p.write_text(p.read_text()+"\n#define min(a,b) ((a)<(b)?(a):(b))\n#define BUILD_BUG_ON(x) _Static_assert(!(x),\"build bug\")\n#define WARN_ON_ONCE(x) (x)\n"+table+"\n"+macros+"\n"+caps+"\n"+h+"\n"+body)
    refs=[];reports=[]
    for opt in ("-O0","-O2","-O3"):
        so=d/("hex"+opt[2:]+".so");run("cc","-shared","-fPIC","-fno-builtin",opt,str(p),"-o",str(so));lib=C.CDLL(str(so));f=lib.seq_buf_putmem_hex;f.argtypes=[C.POINTER(ST),P,C.c_uint];f.restype=C.c_int
        refs.append(f);reports.append(dict(opt=opt,sha256=sha(so.read_bytes())))
    return refs,reports,sha(p.read_bytes())
def hbuild(comp,d,source,wrong=False):
    pin=next(r for r in json.loads((ROOT/"compatibility/native-linux-hex-shared-pack-v2.json").read_text())["selected_modules"] if r["module"]=="linux_hex_nibble_pack_v1")
    provider=nibble.SOURCE.read_bytes()
    rows=[dict(module=SRC.stem,source=source,source_sha256=sha(source),object_sha256=sha(native(comp,source))),dict(pin,source=provider)]
    needle=b'lower:u64 = const() {"value":87}';assert provider.count(needle)==1
    f,r=build_graph(comp,rows,d,5,2,{nibble.SOURCE.stem:provider.replace(needle,b'lower:u64 = const() {"value":88}')} if wrong else None)
    return f["native_linux_seq_buf_putmem_hex_v1"],r
def reached(size,used,raw_count):
    count=raw_count&0xffffffff;at=0
    while count:
        n=min(count,8);at+=n;need=2*n+1
        if used+need>size:return at
        count-=n;used+=need
    return at
def model(old,used,data,raw_count):
    size=len(old);count=raw_count&0xffffffff;at=0;after=bytearray(old)
    while count:
        n=min(count,8)
        if at+n>len(data):return INVALID,old
        piece=data[at:at+n][::-1].hex().encode()+b" "
        if used+len(piece)>size:return append.packed(size+1,-1),bytes(after)
        after[used:used+len(piece)]=piece;used+=len(piece);at+=n;count-=n
    return append.packed(used,0),bytes(after)
def corpus():
    rng=random.Random(24122498)
    for size in range(66):
        for used in sorted({0,size//2,size,size+1}):
            old=rng.randbytes(size)
            for n in (*range(26),0xffffffff,1<<32,0x100000009):
                need=reached(size,used,n);data=rng.randbytes(need)
                yield old,used,data,n,True,0
    for byte in range(256):
        for n in (1,7,8,9,15,16,17):
            yield b"\x91"*64,0,bytes([byte])*n,n,True,0
    for i in range(2000):
        size=rng.randrange(256);used=rng.randrange(size+2);n=rng.choice([rng.randrange(257),0xffffffff,0x100000000+rng.randrange(257)])
        need=reached(size,used,n);data=rng.randbytes(need+(i%4));yield rng.randbytes(size),used,data,n,bool(i&1),i%8
    for used in (0,1,65535,65536,65537):
        for n in (0,1,7,8,9,65536,0xffffffff):
            need=reached(65536,used,n);yield b"\x91"*65536,used,rng.randbytes(need),n,True,0
def main():
    p=argparse.ArgumentParser();p.add_argument("compiler",type=Path);p.add_argument("output",type=Path);a=p.parse_args();comp=a.compiler.resolve();assert sha(comp.read_bytes())==COMPILER_SHA
    source=SRC.read_bytes();stream=hashlib.sha256();count=overflow=partial=shortened=zero=0
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);cd=d/"c";cd.mkdir();gd=d/"g";gd.mkdir();refs,creport,csha=cbuild(cd);f,hreport=hbuild(comp,gd,source)
        for old,used,data,n,end,pad in corpus():
            want,after=model(old,used,data,n);assert want!=INVALID;g=Guard(data,end,pad);b=WriteGuard(old,not end,pad)
            ptr=g.base if n&0xffffffff==0 else g.pointer
            try:
                got=f(b.pointer,len(old),ptr,len(data),used,n);assert got==want,(len(old),used,n,got,want);b.check(after)
                for r in refs:
                    z=WriteGuard(old,not end,pad)
                    try:s=ST(z.pointer,len(old),used);rc=r(C.byref(s),ptr,n&0xffffffff);assert append.packed(s.len,rc)==want;z.check(after)
                    finally:z.close()
                count+=1;over=want&0xffffffff==0xffffffff;overflow+=over;partial+=over and after!=old;shortened+=len(data)<n&0xffffffff;zero+=n&0xffffffff==0
                stream.update(struct.pack("<Q",got)+after)
            finally:g.close();b.close()
        malformed=0
        for old,used,data,count0 in ((b"x"*17,0,b"1"*7,8),(b"x"*17,0,b"1"*8,9),(b"x"*17,18,b"1"*7,8),(b"x"*1,3,b"",0)):
            g=Guard(data,True);b=WriteGuard(old,True)
            try:assert f(b.pointer,len(old),g.pointer,len(data),used,count0)==INVALID;b.check(old);malformed+=1
            finally:g.close();b.close()
        md=d/"wrong";md.mkdir();mf,mreport=hbuild(comp,md,source,True);g=Guard(b"\xab",True);b=WriteGuard(b"\x91"*3,True)
        try:assert mf(b.pointer,3,g.pointer,1,0,1)==append.packed(3,0);b.check(b"bc ");assert model(b.data,0,g.data,1)[1]==b"ab "
        finally:g.close();b.close()
        assert hreport["modules"][0]["object_sha256"]==mreport["modules"][0]["object_sha256"]
    report={"status":"PASS","scope":"ordinary caller-owned little-endian seq-buffer 8-byte hex groups; no actual kernel text/logging/path","linux_revision":"7595a62d45ee1a2297eafa5f2ef5d0a45142d84d","compiler_sha256":COMPILER_SHA,"source_sha256":sha(source),"valid_rows":count,"original_c_comparisons":3*count,"original_overflow_rows":overflow,"original_partial_written_overflow_rows":partial,"original_early_overflow_short_accessible_prefix_rows":shortened,"original_zero_count_no_access_rows":zero,"adapter_no_write_refusals":malformed,"result_stream_sha256":stream.hexdigest(),"original_builds":creport,"original_tu_sha256":csha,"graph":hreport,"compiled_wrong_shared_hex_nibble_detected":{"linked_sha256":mreport["linked_sha256"],"caller_object_unchanged":True},"full_linux":"HOLD","production_symbols_replaced":0}
    a.output.write_text(json.dumps(report,indent=2,sort_keys=True)+"\n");print(json.dumps({k:report[k] for k in ("valid_rows","original_c_comparisons","original_overflow_rows","original_partial_written_overflow_rows","original_early_overflow_short_accessible_prefix_rows","original_zero_count_no_access_rows")}))
if __name__=="__main__":main()
