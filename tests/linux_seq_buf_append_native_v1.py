#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Ordinary pinned seq-buffer bounded append, not kernel output/logging."""
from linux_string_native_v1 import C,P,U,MASK,INVALID,Guard,ROOT,COMPILER_SHA,sha,run,extract
from linux_string_write_native_v1 import WriteGuard
from linux_sized_strscpy_native_v1 import locked
from linux_ordinary_graph_builder_v2 import build_graph
from linux_string_move_native_v1 import native
import linux_string_native_v1 as strings
import argparse,json,hashlib,struct,tempfile,random,re
from pathlib import Path
assert __debug__
SRC=ROOT/"src/linux_seq_buf_append_v1.hepta";BASE=ROOT/"tests/linux_reference/seq_buf_locked"
LOCK={"lib/seq_buf.c":("6ef40850ef77281874e200334ca8aa93d1f29d6b30dc09f0607f661e112ff2cc","a92093f346daaa503e8965c320560ce3ea42ee3b"),"include/linux/seq_buf.h":("829c01d2d307d337919c9a4a1ddb2c911a44f7e795d40cbaacd97a7a637eb727","9f2839e73f8a1dc69cd2a6bc43e79e1628dce5a4")}
OPS=("putmem","puts","putc")
class State(C.Structure):_fields_=[("buffer",P),("size",U),("len",U)]
def cbuild(d):
    text={p:locked(BASE/p,s,b) for p,(s,b) in LOCK.items()}
    raw=text["lib/seq_buf.c"];head=text["include/linux/seq_buf.h"];string=locked(strings.ORIGINAL,strings.ORIGINAL_SHA,strings.ORIGINAL_BLOB)
    struct0=head[head.index("struct seq_buf {"):head.index("};",head.index("struct seq_buf {"))+2]
    overflow=re.search(r"static inline void\nseq_buf_set_overflow\(.*?\n\}",head,re.S).group()
    # Use exact definitions for the original fit and append operations.
    def get(src,signature):
        at=src.index(signature);return src[at:src.index("\n}",at)+2]
    defs=[get(raw,"static bool seq_buf_can_fit(")]+[get(raw,"int seq_buf_"+n+"(") for n in OPS]
    p=d/"original.c";p.write_text("#include <stddef.h>\n#include <stdbool.h>\n#define WARN_ON(x) ((void)(x))\n#define memcpy original_memcpy\n#define strlen original_strlen\n"+struct0+"\n"+overflow+"\n"+get(string,"size_t strlen(")+"\n"+extract(string,"memcpy")+"\n"+"\n".join(defs))
    refs=[];reports=[]
    for opt in ("-O0","-O2","-O3"):
        so=d/(opt[2:]+".so");run("cc","-shared","-fPIC","-fno-builtin",opt,str(p),"-o",str(so))
        lib=C.CDLL(str(so));fns={}
        for n in OPS:
            f=getattr(lib,"seq_buf_"+n);f.argtypes=[C.POINTER(State),P,C.c_uint] if n=="putmem" else [C.POINTER(State),P] if n=="puts" else [C.POINTER(State),C.c_ubyte];f.restype=C.c_int;fns[n]=f
        refs.append(fns);reports.append(dict(opt=opt,sha256=sha(so.read_bytes())))
    return refs,reports,sha(p.read_bytes())
def hbuild(comp,d,source):
    pin=next(r for r in json.loads((ROOT/"compatibility/native-linux-ordinary-lib-graph-v7.json").read_text())["selected_modules"] if r["module"]=="linux_string_cstr_v1")
    rows=[dict(module=SRC.stem,source=source,source_sha256=sha(source),object_sha256=sha(native(comp,source))),dict(pin,source=(ROOT/"src/linux_string_cstr_v1.hepta").read_bytes())]
    f,r=build_graph(comp,rows,d,7,1);return {n:f["native_linux_seq_buf_"+n+"_v1"] for n in OPS},r
def packed(used,rc):return used<<32|(rc&0xffffffff)
def model(op,old,used,data,count):
    size=len(old)
    if op=="puts":
        end=data.index(0);piece=data[:end+1];delta=end
    elif op=="putc":
        piece=bytes([count&255]);delta=1
    else:
        n=count&0xffffffff
        if used+n>size:return packed(size+1,-1),old
        assert n<=len(data)
        piece=data[:n];delta=n
    if used+len(piece)>size:return packed(size+1,-1),old
    return packed(used+delta,0),old[:used]+piece+old[used+len(piece):]
def call(f,op,output,size,input,extent,used,count):
    if op=="putmem":return f[op](output,size,input,extent,used,count)
    if op=="puts":return f[op](output,size,input,extent,used)
    return f[op](output,size,used,count)
def original(r,op,s,input,count):
    if op=="putmem":return r[op](C.byref(s),input,count&0xffffffff)
    if op=="puts":return r[op](C.byref(s),input)
    return r[op](C.byref(s),count&255)
def corpus():
    rng=random.Random(24122496)
    for size in range(65):
        for used in sorted({0,size//2,size,size+1}):
            old=rng.randbytes(size)
            for n in (0,1,2,max(0,size-used),max(0,size-used+1),size+2,0xffffffff,1<<32):
                if n<=65536:data=rng.randbytes(n)
                else:data=b""
                yield "putmem",old,used,data,n,True,0
            for data in (b"\0",b"a\0",b"ab\0",b"\xff\0",rng.randbytes(size//2).replace(b"\0",b"x")+b"\0tail",b"x"*size+b"\0"):
                yield "puts",old,used,data,0,True,0
            for x in (0,1,127,128,255,256,MASK):yield "putc",old,used,b"",x,True,0
    for i in range(2000):
        size=rng.randrange(256);used=rng.randrange(size+2);old=rng.randbytes(size);op=OPS[i%3];data=rng.randbytes(rng.randrange(257))
        if op=="puts":data+=b"\0"
        count=rng.randrange(len(data)+1) if op=="putmem" else rng.getrandbits(64)&MASK
        yield op,old,used,data,count,bool(i&1),i%8
    for used in (0,65535,65536,65537):
        old=b"\x91"*65536
        for data in (b"",b"x",b"x"*65536):
            yield "putmem",old,used,data,len(data),True,0
        yield "puts",old,used,b"x"*65535+b"\0",0,True,0
        yield "putc",old,used,b"",0xff,True,0
def main():
    p=argparse.ArgumentParser();p.add_argument("compiler",type=Path);p.add_argument("output",type=Path);a=p.parse_args();comp=a.compiler.resolve();assert sha(comp.read_bytes())==COMPILER_SHA
    src=SRC.read_bytes();counts={n:0 for n in OPS};overflow=deadcases=0;stream=hashlib.sha256()
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);cd=d/"c";cd.mkdir();gd=d/"g";gd.mkdir();refs,creport,csha=cbuild(cd);f,hreport=hbuild(comp,gd,src)
        for op,old,used,data,count,end,pad in corpus():
            want,after=model(op,old,used,data,count);g=Guard(data,end,pad);b=WriteGuard(old,not end,pad)
            # Original putmem either skips source on overflow or copies
            # count zero. On these cases use inaccessible source itself.
            noaccess=op=="putmem" and (want&0xffffffff==0xffffffff or count&0xffffffff==0)
            ptr=g.base if noaccess else g.pointer
            try:
                got=call(f,op,b.pointer,len(old),ptr,len(data),used,count);assert got==want,(op,len(old),used,count,got,want);b.check(after)
                for r in refs:
                    z=WriteGuard(old,not end,pad)
                    try:
                        s=State(z.pointer,len(old),used);rc=original(r,op,s,ptr,count);assert packed(s.len,rc)==want;z.check(after)
                    finally:z.close()
                counts[op]+=1;overflow+=want&0xffffffff==0xffffffff;deadcases+=noaccess;stream.update(struct.pack("<Q",got)+after)
            finally:g.close();b.close()
        # Explicit sequence: strings write trailing NUL without counting it,
        # raw and char append overwrite that NUL; overflow remains sticky.
        old=b"\x91"*7;state=old;used=0;b=WriteGuard(old,True);zs=[WriteGuard(old,True) for _ in refs];ss=[State(z.pointer,len(old),0) for z in zs];seq=0
        try:
            for op,data,count in (("puts",b"ab\0",0),("putc",b"",33),("putmem",b"XY",2),("puts",b"z\0",0),("putc",b"",63),("putmem",b"Q",1),("puts",b"ignored\0",0),("putmem",b"",0)):
                g=Guard(data,True)
                try:
                    want,after=model(op,state,used,data,count);assert call(f,op,b.pointer,len(old),g.pointer,len(data),used,count)==want;b.check(after)
                    for r,z,s in zip(refs,zs,ss):
                        rc=original(r,op,s,g.pointer,count);assert packed(s.len,rc)==want;z.check(after)
                    state=after;used=want>>32;seq+=1
                finally:g.close()
        finally:b.close();[z.close() for z in zs]
        assert used==8 and seq==8
        invalid=0;dead=Guard(b"",True);g=Guard(b"abc",True);b=WriteGuard(b"\x91"*8,True)
        try:
            assert f["putmem"](b.pointer,8,dead.base,0,0,1)==INVALID;invalid+=1
            assert f["puts"](b.pointer,8,g.pointer,3,0)==INVALID;invalid+=1
            for op in OPS:
                assert call(f,op,b.pointer,8,dead.base,0,10,0)==INVALID;invalid+=1
            assert f["putc"](dead.base,65537,0,1)==INVALID;invalid+=1
            b.check(b.data)
        finally:dead.close();g.close();b.close()
        needle=b'o_one_DO_NOT_USE';n1=b'  one:u64 = const() {"value":1}\n  error:u64 = const() {"value":4294967295}';n2=b'branch l_ok copy(l_output,l_input,l_used,l_count,l_len) invalid()';assert src.count(n1)==src.count(n2)==1
        wrong=src.replace(n1,b'  one:u64 = const() {"value":2}\n  error:u64 = const() {"value":4294967295}').replace(n2,b'branch l_ok copy(l_output,l_input,l_used,l_count,l_count) invalid()')
        md=d/"wrong";md.mkdir();mf,mreport=hbuild(comp,md,wrong);g=Guard(b"a\0",True);b=WriteGuard(b"\x91"*2,True)
        try:
            assert mf["puts"](b.pointer,2,g.pointer,2,0)==packed(2,0);b.check(b"a\0")
            assert mf["putc"](b.pointer,2,2,9)==packed(4,-1);b.check(b"a\0")
        finally:g.close();b.close()
        assert hreport["modules"][1]["object_sha256"]==mreport["modules"][1]["object_sha256"]
    report={"status":"PASS","scope":"ordinary caller-owned bounded seq-buffer append; explicit state len and rc, no actual kernel logging/trace/file/access","linux_revision":"7595a62d45ee1a2297eafa5f2ef5d0a45142d84d","original_locks":{p:dict(sha256=s,git_blob=b) for p,(s,b) in LOCK.items()},"compiler_sha256":COMPILER_SHA,"source_sha256":sha(src),"valid_rows_by_export":counts,"original_C_comparisons":3*(sum(counts.values())+seq),"overflow_rows":overflow,"original_no_source_access_rows":deadcases,"actual_composed_sequence_steps":seq,"adapter_no_write_refusals":invalid,"result_stream_sha256":stream.hexdigest(),"original_builds":creport,"original_tu_sha256":csha,"graph":hreport,"compiled_wrong_nul_increment_and_overflow_marker":{"linked_sha256":mreport["linked_sha256"],"strlen_provider_unchanged":True},"production_symbols_replaced":0,"full_linux":"HOLD"}
    a.output.write_text(json.dumps(report,indent=2,sort_keys=True)+"\n");print(json.dumps({k:report[k] for k in ("valid_rows_by_export","original_C_comparisons","overflow_rows","original_no_source_access_rows")}))
if __name__=="__main__":main()
