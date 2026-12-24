#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exact ordinary seq-buffer header helper profile and append/state composition."""
from linux_string_native_v1 import C,P,U,MASK,INVALID,Guard,ROOT,COMPILER_SHA,sha,run
from linux_string_write_native_v1 import WriteGuard
from linux_sized_strscpy_native_v1 import locked
from linux_ordinary_graph_builder_v2 import build_graph
from linux_string_move_native_v1 import native
import linux_seq_buf_append_native_v1 as append
import argparse,json,hashlib,struct,tempfile,random
from pathlib import Path
assert __debug__
SRC=ROOT/"src/linux_seq_buf_state_v1.hepta";BASE=append.BASE
OPS=("clear","init","has_overflowed","set_overflow","buffer_left","used","str","get_buf","commit","pop")
State=append.State
def cbuild(d):
    for path,(s,b) in append.LOCK.items():locked(BASE/path,s,b)
    shim=d/"linux";shim.mkdir()
    (shim/"types.h").write_text("#include <stdbool.h>\n#include <stddef.h>\n#include <stdint.h>\n#include <stdarg.h>\ntypedef uint32_t u32;\n#define __printf(a,b)\n#define __user\nstruct path;\n")
    (shim/"bug.h").write_text("#include <stdlib.h>\n#define WARN_ON(x) (x)\n#define BUG_ON(x) do { if (x) abort(); } while (0)\n")
    (shim/"minmax.h").write_text("#define min(a,b) ((a)<(b)?(a):(b))\n")
    (shim/"seq_file.h").write_text("struct seq_file;\n")
    c=d/"original.c";c.write_text('''#include <linux/seq_buf.h>
void original_clear(struct seq_buf *s) {seq_buf_clear(s);}
void original_init(struct seq_buf *s,char *buf,unsigned int n) {seq_buf_init(s,buf,n);}
unsigned int original_has_overflowed(struct seq_buf *s) {return seq_buf_has_overflowed(s);}
void original_set_overflow(struct seq_buf *s) {seq_buf_set_overflow(s);}
unsigned int original_buffer_left(struct seq_buf *s) {return seq_buf_buffer_left(s);}
unsigned int original_used(struct seq_buf *s) {return seq_buf_used(s);}
const char *original_str(struct seq_buf *s) {return seq_buf_str(s);}
size_t original_get_buf(struct seq_buf *s,char **p) {return seq_buf_get_buf(s,p);}
void original_commit(struct seq_buf *s,int num) {seq_buf_commit(s,num);}
int original_pop(struct seq_buf *s) {return seq_buf_pop(s);}
''')
    refs=[];reports=[]
    for opt in ("-O0","-O2","-O3"):
        so=d/(opt[2:]+".so");run("cc","-shared","-fPIC","-fsigned-char",opt,"-I"+str(d),"-I"+str(BASE/"include"),str(c),"-o",str(so))
        lib=C.CDLL(str(so));fns={}
        for op in OPS:
            f=getattr(lib,"original_"+op);f.argtypes=[C.POINTER(State)]
            if op=="init":f.argtypes+=[P,C.c_uint]
            if op=="get_buf":f.argtypes+=[C.POINTER(P)]
            if op=="commit":f.argtypes+=[C.c_int]
            f.restype=P if op=="str" else U if op=="get_buf" else C.c_uint if op in ("has_overflowed","buffer_left","used") else C.c_int if op=="pop" else None
            fns[op]=f
        refs.append(fns);reports.append(dict(optimization=opt,signed_char=True,sha256=sha(so.read_bytes())))
    return refs,reports,sha(c.read_bytes())
def hbuild(comp,d,source):
    lock=json.loads((ROOT/"compatibility/native-linux-seq-buf-append-v1-linux-source-lock.json").read_text());pins={r["module"]:r for r in lock["native_modules"]}
    rows=[dict(module=SRC.stem,source=source,source_sha256=sha(source),object_sha256=sha(native(comp,source)))]
    for n in ("linux_seq_buf_append_v1","linux_string_cstr_v1"):rows.append(dict(pins[n],source=(ROOT/"src"/(n+".hepta")).read_bytes()))
    f,r=build_graph(comp,rows,d,17,1);return {n:f["native_linux_seq_buf_"+n+"_v1"] for n in (*OPS,*append.OPS)},r
def pack_get(size,used):return (used<<32)|(size-used) if used<size else 0xffffffff00000000
def pack_pop(data,used):
    if not used:return 0xffffffff
    value=data[used-1];return ((used-1)<<32)|((value if value<128 else value-256)&0xffffffff)
def main():
    p=argparse.ArgumentParser();p.add_argument("compiler",type=Path);p.add_argument("output",type=Path);a=p.parse_args();comp=a.compiler.resolve();assert sha(comp.read_bytes())==COMPILER_SHA
    src=SRC.read_bytes();rng=random.Random(24122497);counts={op:0 for op in OPS};stream=hashlib.sha256();invalid=deadrows=0
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);cd=d/"c";cd.mkdir();ad=d/"a";ad.mkdir();gd=d/"g";gd.mkdir();refs,creport,csha=cbuild(cd);arefs,_,_=append.cbuild(ad);f,hreport=hbuild(comp,gd,src)
        def note(op,result,data=b""):
            counts[op]+=1;stream.update(op.encode()+b"\0"+struct.pack("<Q",result)+data)
        for size in (*range(33),63,64,65,65535,65536):
            for used in sorted({0,size//2,size,size+1}):
                old=rng.randbytes(size);g=Guard(old,True)
                try:
                    expected={"has_overflowed":int(used>size),"buffer_left":max(0,size-used),"used":min(used,size),"get_buf":pack_get(size,used),"set_overflow":size+1}
                    for op,want in expected.items():
                        got=f[op](size) if op=="set_overflow" else f[op](size,used);assert got==want
                        for r in refs:
                            s=State(g.pointer,size,used)
                            if op=="get_buf":
                                ptr=P(1);n=r[op](C.byref(s),C.byref(ptr));orig=((ptr.value-g.pointer)<<32)|n if ptr.value else 0xffffffff00000000
                                assert orig==want
                            elif op=="set_overflow":r[op](C.byref(s));assert s.len==want
                            else:assert r[op](C.byref(s))==want
                        note(op,got)
                    for raw in (0,1,max(0,size-used),0xffffffff,0x80000000,0x100000001):
                        num=C.c_int(raw&0xffffffff).value;want=size+1 if num<0 else used+num
                        got=f["commit"](size,used,raw)
                        if num>=0 and want>size:
                            assert got==INVALID;invalid+=1;continue
                        assert got==want
                        for r in refs:
                            s=State(g.pointer,size,used);r["commit"](C.byref(s),num);assert s.len==want
                        note("commit",got)
                    if used<=size:
                        got=f["pop"](g.base if not used else g.pointer,size,used);want=pack_pop(old,used);assert got==want
                        for r in refs:
                            s=State(g.base if not used else g.pointer,size,used);ret=r["pop"](C.byref(s));assert append.packed(s.len,ret)==want
                        note("pop",got);deadrows+=not used
                    else:
                        assert f["pop"](g.base,size,used)==INVALID;invalid+=1
                finally:g.close()
                for op in ("clear","init","str"):
                    b=WriteGuard(old,True);ptr=b.base if not size else b.pointer
                    try:
                        if op=="str":
                            got=f[op](ptr,size,used);want=0 if size else MASK
                            index=min(used,size-1);after=old[:index]+b"\0"+old[index+1:] if size else old
                        else:
                            got=f[op](ptr,size);want=0;after=b"\0"+old[1:] if size else old
                        assert got==want;b.check(after)
                        for r in refs:
                            z=WriteGuard(old,True);zp=z.base if not size else z.pointer
                            try:
                                s=State(zp,size,used)
                                if op=="init":r[op](C.byref(s),zp,size);assert (s.buffer,s.size,s.len)==(zp,size,0)
                                elif op=="clear":r[op](C.byref(s));assert s.len==0
                                else:
                                    value=r[op](C.byref(s));assert s.len==used
                                    if size:assert value==zp
                                    else:assert C.string_at(value)==b""
                                z.check(after)
                            finally:z.close()
                        note(op,got,after);deadrows+=not size
                    finally:b.close()
        for byte in range(256):
            for used in (1,2,8,17):
                data=b"x"*(used-1)+bytes([byte])+b"tail";g=Guard(data,True)
                try:
                    got=f["pop"](g.pointer,len(data),used);want=pack_pop(data,used);assert got==want
                    for r in refs:s=State(g.pointer,len(data),used);ret=r["pop"](C.byref(s));assert append.packed(s.len,ret)==want
                    note("pop",got)
                finally:g.close()
        # Actual normal state-and-append operations on the same caller
        # bytes/descriptor, with original inline + append library reference.
        old=b"\x91"*8;b=WriteGuard(old,True);zs=[WriteGuard(old,True) for _ in refs];ss=[State(z.pointer,8,99) for z in zs]
        sequence=0
        try:
            assert f["init"](b.pointer,8)==0;b.check(b"\0"+old[1:]);used=0;state=b"\0"+old[1:]
            for r,z,s in zip(refs,zs,ss):r["init"](C.byref(s),z.pointer,8);z.check(state)
            sequence+=1
            for op,data,count in (("puts",b"ab\0",0),("putc",b"",0x80),("str",b"",0),("pop",b"",0),("putmem",b"XY",2),("get_buf",b"",0),("commit",b"Q",1),("str",b"",0),("commit",b"",-1),("str",b"",0),("clear",b"",0)):
                g=Guard(data,True)
                try:
                    if op in append.OPS:
                        want,newstate=append.model(op,state,used,data,count)
                        assert append.call(f,op,b.pointer,8,g.pointer,len(data),used,count)==want;b.check(newstate);newused=want>>32
                        for r,z,s in zip(arefs,zs,ss):rc=append.original(r,op,s,g.pointer,count);assert append.packed(s.len,rc)==want;z.check(newstate)
                    elif op=="str":
                        newused=used;idx=min(used,7);newstate=state[:idx]+b"\0"+state[idx+1:]
                        assert f["str"](b.pointer,8,used)==0;b.check(newstate)
                        for r,z,s in zip(refs,zs,ss):assert r["str"](C.byref(s))==z.pointer;z.check(newstate)
                    elif op=="pop":
                        want=pack_pop(state,used);newused=want>>32;newstate=state
                        assert f["pop"](b.pointer,8,used)==want;b.check(state)
                        for r,z,s in zip(refs,zs,ss):ret=r["pop"](C.byref(s));assert append.packed(s.len,ret)==want;z.check(state)
                    elif op=="get_buf":
                        want=pack_get(8,used);newused=used;newstate=state;assert f["get_buf"](8,used)==want
                        for r,z,s in zip(refs,zs,ss):
                            ptr=P();n=r["get_buf"](C.byref(s),C.byref(ptr));assert ((ptr.value-z.pointer)<<32)|n==want
                    elif op=="commit":
                        if count>0:
                            # Ordinary caller writes inside the acquired range.
                            C.memmove(b.pointer+used,data,count)
                            for z in zs:C.memmove(z.pointer+used,data,count)
                            newstate=state[:used]+data+state[used+count:];b.check(newstate)
                            for z in zs:z.check(newstate)
                            newused=used+count
                        else:newstate=state;newused=9
                        assert f["commit"](8,used,count&MASK)==newused
                        for r,s in zip(refs,ss):r["commit"](C.byref(s),count);assert s.len==newused
                    else:
                        newused=0;newstate=b"\0"+state[1:];assert f["clear"](b.pointer,8)==0;b.check(newstate)
                        for r,z,s in zip(refs,zs,ss):r["clear"](C.byref(s));assert s.len==0;z.check(newstate)
                    used,state=newused,newstate;sequence+=1
                finally:g.close()
        finally:b.close();[z.close() for z in zs]
        dead=Guard(b"",True)
        try:
            for op in ("clear","init"):
                assert f[op](dead.base,65537)==INVALID;invalid+=1
            assert f["str"](dead.base,65537,0)==INVALID;invalid+=1
            for op in ("has_overflowed","buffer_left","used","get_buf"):
                assert f[op](8,10)==INVALID;invalid+=1
            assert f["set_overflow"](65537)==INVALID;invalid+=1
            assert f["commit"](8,10,0xffffffff)==INVALID;invalid+=1
        finally:dead.close()
        n=b'l_signmask:u64 = const() {"value":4294967040}';assert src.count(n)==1
        md=d/"wrong";md.mkdir();mf,mreport=hbuild(comp,md,src.replace(n,b'l_signmask:u64 = const() {"value":0}'));g=Guard(b"\x80",True)
        try:assert mf["pop"](g.pointer,1,1)==128 and pack_pop(g.data,1)==0xffffff80
        finally:g.close()
        assert [r["object_sha256"] for r in hreport["modules"][1:]]==[r["object_sha256"] for r in mreport["modules"][1:]]
    report={"status":"PASS","scope":"ordinary seq buffer inline state and caller-owned bytes; no actual kernel outputs","linux_revision":"7595a62d45ee1a2297eafa5f2ef5d0a45142d84d","compiler_sha256":COMPILER_SHA,"source_sha256":sha(src),"valid_rows_by_export":counts,"original_c_comparisons":3*(sum(counts.values())+sequence),"original_buffer_noaccess_rows":deadrows,"adapter_refusals_excluding_original_bug_on_oob_domains":invalid,"actual_state_append_sequence_steps":sequence,"result_stream_sha256":stream.hexdigest(),"original_builds":creport,"original_header_wrapper_sha256":csha,"graph":hreport,"compiled_wrong_signed_char_pop":{"wrong":128,"expected":0xffffff80,"other_provider_objects_unchanged":2,"linked_sha256":mreport["linked_sha256"]},"production_symbols_replaced":0,"full_linux":"HOLD"}
    a.output.write_text(json.dumps(report,indent=2,sort_keys=True)+"\n");print(json.dumps({k:report[k] for k in ("valid_rows_by_export","original_c_comparisons","original_buffer_noaccess_rows","adapter_refusals_excluding_original_bug_on_oob_domains","actual_state_append_sequence_steps")}))
if __name__=="__main__":main()
