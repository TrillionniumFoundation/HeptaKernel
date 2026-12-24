#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Original seq decimal supplied-value formatting on an ordinary caller buffer."""
from linux_string_native_v1 import C,P,U,MASK,INVALID,Guard,ROOT,COMPILER_SHA,sha,run,extract
from linux_string_write_native_v1 import WriteGuard
from linux_sized_strscpy_native_v1 import locked
from linux_ordinary_graph_builder_v3 import build_graph
from linux_string_move_native_v1 import native
import linux_string_native_v1 as strings
import linux_num_to_str_native_v1 as decimal
import argparse,re,json,hashlib,struct,tempfile,random
from pathlib import Path
assert __debug__
SRC=ROOT/"src/linux_seq_decimal_values_v1.hepta";BASE=ROOT/"tests/linux_reference/seq_decimal_locked"
LOCK={"fs/seq_file.c":("8acf45ba2f4ee7e088d55bc26c58d41d6f894a19b9beae1e630aba077fb52f33","456c78719fd063bdfd0838979b226ce68f360eaa"),"include/linux/seq_file.h":("2170730e394ff4906d7488b57d6bacb52cd2d3891477113834d7c3a062ca66d0","dc0e8c62d9e078d2a9b7d9625877eb23c63326ce")}
OPS=("ull_width","ull","ll")
class State(C.Structure):_fields_=[("buf",P),("size",U),("from_",U),("count",U)]
def cbuild(d):
    decimal.cbuild(d);raw=locked(BASE/"fs/seq_file.c",*LOCK["fs/seq_file.c"]);head=locked(BASE/"include/linux/seq_file.h",*LOCK["include/linux/seq_file.h"]);string=locked(strings.ORIGINAL,strings.ORIGINAL_SHA,strings.ORIGINAL_BLOB)
    prefix=head[head.index("struct seq_file {"):head.index("\tsize_t pad_until;")]+ "};\n"
    def get(s,signature):a=s.index(signature);return s[a:s.index("\n}",a)+2]
    defs=[get(raw,"static void seq_set_overflow("),get(raw,"int seq_write("),get(raw,"void seq_putc("),get(raw,"void __seq_puts("),get(head,"static __always_inline void seq_puts(")]+[get(raw,"void seq_put_decimal_"+n+"(") for n in OPS]
    c=d/"original.c";c.write_text(c.read_text()+"\n#include <stddef.h>\n#define memcpy original_memcpy\n#define strlen original_strlen\n#ifndef __always_inline\n#define __always_inline inline __attribute__((always_inline))\n#endif\n"+prefix+"\n"+get(string,"size_t strlen(")+"\n"+extract(string,"memcpy")+"\n"+"\n".join(defs))
    refs=[];reports=[]
    for opt,ubsan in (("-O0",False),("-O2",False),("-O2",True)):
        so=d/f"seq{len(refs)}.so";flags=["-fsanitize=undefined","-fno-sanitize-recover=undefined"] if ubsan else []
        run("cc","-shared","-fPIC","-fwrapv","-fno-builtin","-fno-strict-aliasing",opt,*flags,str(c),"-o",str(so));lib=C.CDLL(str(so));fns={}
        for op in OPS:
            f=getattr(lib,"seq_put_decimal_"+op);f.argtypes=[C.POINTER(State),P,C.c_int64 if op=="ll" else U]+([C.c_uint] if op=="ull_width" else []);f.restype=None;fns[op]=f
        refs.append(fns);reports.append(dict(opt=opt,ubsan=ubsan,sha256=sha(so.read_bytes())))
    return refs,reports,sha(c.read_bytes())
def hbuild(comp,d,wrong=False):
    locks=json.loads((ROOT/"compatibility/native-linux-num-to-str-v1-linux-source-lock.json").read_text())["native_modules"];pins={r["module"]:r for r in locks}
    r=next(r for r in json.loads((ROOT/"compatibility/native-linux-ordinary-lib-graph-v7.json").read_text())["selected_modules"] if r["module"]=="linux_string_cstr_v1");pins[r["module"]]=r
    source=SRC.read_bytes();rows=[dict(module=SRC.stem,source=source,source_sha256=sha(source),object_sha256=sha(native(comp,source)))]
    for n in (decimal.SRC.stem,decimal.PROVIDER.stem,"linux_string_cstr_v1"):rows.append(dict(pins[n],source=(ROOT/"src"/(n+".hepta")).read_bytes()))
    dp=decimal.SRC.read_bytes();needle=b'b_ascii:u64 = const() {"value":48}';assert dp.count(needle)==1
    f,r=build_graph(comp,rows,d,11,5,{decimal.SRC.stem:dp.replace(needle,b'b_ascii:u64 = const() {"value":49}')} if wrong else None)
    return {n:f["native_linux_seq_put_decimal_"+n+"_v1"] for n in OPS},r
def config(count,width,null):return ((width&0xffffffff)<<32)|(int(null)<<31)|count
def model(op,old,count,delimiter,num,width,null):
    size=len(old);out=bytearray(old);initial=3 if op=="ll" else 2
    if count+initial>=size:return size,old
    if not null:
        length=delimiter.index(0)
        if count+length>=size:return size,old
        out[count:count+length]=delimiter[:length];count+=length
    if op=="ll":
        if count+2>=size:return size,bytes(out)
        value=C.c_int64(num&MASK).value
        if value<0:
            out[count]=45;count+=1;value=C.c_int64(-value).value
        if value<10:
            out[count]=(value+48)&255;return count+1,bytes(out)
        width=0;num=value
    else:
        width=(width&0xffffffff) if op=="ull_width" else 0;width=width or 1
        if count+width>=size:return size,bytes(out)
    rc,text=decimal.model(num,size-count,width)
    if not rc:return size,bytes(out)
    out[count:count+rc]=text;return count+rc,bytes(out)
def original(r,op,s,delimiter,num,width):
    if op=="ull_width":r[op](C.byref(s),delimiter,num,width&0xffffffff)
    else:r[op](C.byref(s),delimiter,C.c_int64(num).value if op=="ll" else num)
def corpus():
    rng=random.Random(24122505);nums=(0,1,9,10,11,99,123,1<<63,(1<<63)-1,(1<<63)+1,MASK)
    dels=((True,b""),(False,b"\0"),(False,b" \0"),(False,b"xy\0tail"),(False,b"abcdef\0"))
    for size in range(65):
        for count in sorted({0,size//2,max(0,size-2),max(0,size-3),size}):
            old=rng.randbytes(size)
            for op in OPS:
                for j,num in enumerate(nums):
                    null,delimiter=dels[(size+count+j)%len(dels)];width=(0,1,2,7,20,0xffffffff,0x100000000)[(j+count)%7]
                    yield op,old,count,delimiter,num,width,null,True,0
    for op in OPS:
        for oldlen in range(16):
            for count in range(oldlen+1):
                for null,delimiter in dels:
                    yield op,b"\x91"*oldlen,count,delimiter,1<<63 if op=="ll" else MASK,oldlen//2,null,True,0
    for i in range(3000):
        size=rng.randrange(256);count=rng.randrange(size+1);op=OPS[i%3];null=bool(i%5==0);delimiter=rng.randbytes(i%16)+b"\0"
        yield op,rng.randbytes(size),count,delimiter,rng.getrandbits(64),rng.randrange(64),null,bool(i&1),i%8
    for op in OPS:
        for width in (0,1,65532,65535,65536):
            yield op,b"\x91"*65536,0,b":\0",MASK if op!="ll" else 1<<63,width,False,True,0
def main():
    p=argparse.ArgumentParser();p.add_argument("compiler",type=Path);p.add_argument("output",type=Path);a=p.parse_args();comp=a.compiler.resolve();assert sha(comp.read_bytes())==COMPILER_SHA
    counts={n:0 for n in OPS};overflow=partial=no_delim=wrapped_min=0;stream=hashlib.sha256()
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);cd=d/"c";cd.mkdir();gd=d/"g";gd.mkdir();refs,creport,csha=cbuild(cd);f,hreport=hbuild(comp,gd)
        for op,old,used,delimiter,num,width,null,end,pad in corpus():
            rc,want=model(op,old,used,delimiter,num,width,null);g=Guard(delimiter,end,pad);b=WriteGuard(old,not end,pad)
            noaccess=null or used+(3 if op=="ll" else 2)>=len(old);ptr=g.base if noaccess else g.pointer
            try:
                got=f[op](b.pointer,len(old),ptr,len(delimiter),num,config(used,width,null));assert got==rc,(op,len(old),used,num,width,got,rc,want);b.check(want)
                for r in refs:
                    z=WriteGuard(old,not end,pad)
                    try:
                        s=State(z.pointer,len(old),0,used);original(r,op,s,None if null else ptr,num,width);assert s.count==rc,(op,len(old),used,num,width,s.count,rc);z.check(want)
                    finally:z.close()
                counts[op]+=1;overflow+=rc==len(old);partial+=rc==len(old) and want!=old;no_delim+=noaccess
                if op=="ll" and num==1<<63 and used+3<len(old):
                    position=used+(0 if null else delimiter.index(0))
                    if position+2<len(old):
                        assert want[position:position+2]==b"-0"
                        wrapped_min+=1
                stream.update(struct.pack("<Q",got)+want)
            finally:g.close();b.close()
        # Explicit original signed wrap corner, ordinary count state only.
        g=Guard(b"\0",True);b=WriteGuard(b"\x91"*8,True)
        try:
            assert f["ll"](b.pointer,8,g.pointer,1,1<<63,config(0,0,False))==2;b.check(b"-0"+b"\x91"*6)
            for r in refs:
                z=WriteGuard(b"\x91"*8,True)
                try:s=State(z.pointer,8,0,0);original(r,"ll",s,g.pointer,1<<63,0);assert s.count==2;z.check(b"-0"+b"\x91"*6)
                finally:z.close()
            counts["ll"]+=1;wrapped_min+=1
        finally:g.close();b.close()
        invalid=0;dead=Guard(b"",True);g=Guard(b"abc",True);b=WriteGuard(b"\x91"*8,True)
        try:
            for op in OPS:
                assert f[op](b.pointer,8,g.pointer,3,1,config(0,0,False))==INVALID;b.check(b.data);invalid+=1
                assert f[op](b.pointer,8,dead.base,0,1,config(9,0,False))==INVALID;b.check(b.data);invalid+=1
            assert f["ull"](dead.base,65537,dead.base,0,1,config(0,0,True))==INVALID;invalid+=1
        finally:dead.close();g.close();b.close()
        md=d/"wrong";md.mkdir();mf,mreport=hbuild(comp,md,True);g=Guard(b"x\0",True);b=WriteGuard(b"\x91"*8,True)
        try:
            assert mf["ull_width"](b.pointer,8,g.pointer,2,42,config(0,0,False))==3;b.check(b"x53"+b"\x91"*5)
        finally:g.close();b.close()
        good={r["module"]:r["object_sha256"] for r in hreport["modules"]};bad={r["module"]:r["object_sha256"] for r in mreport["modules"]};assert [n for n in good if good[n]!=bad[n]]==[decimal.SRC.stem]
    report={"status":"PASS","scope":"ordinary supplied numeric decimal delimiter output on caller-owned bytes; no actual seq_file/proc/file/kernel state","linux_revision":"7595a62d45ee1a2297eafa5f2ef5d0a45142d84d","original_locks":{p:dict(sha256=s,git_blob=b) for p,(s,b) in LOCK.items()},"compiler_sha256":COMPILER_SHA,"source_sha256":sha(SRC.read_bytes()),"valid_rows_by_export":counts,"original_c_comparisons":3*sum(counts.values()),"original_count_at_size_rows":overflow,"original_partial_bytes_at_size_rows":partial,"original_no_delimiter_access_rows":no_delim,"original_signed_wrap_minimum_minus_zero_rows":wrapped_min,"adapter_no_write_refusals":invalid,"result_stream_sha256":stream.hexdigest(),"original_builds":creport,"original_tu_sha256":csha,"graph":hreport,"compiled_wrong_shared_decimal_negative":{"linked_sha256":mreport["linked_sha256"],"other_objects_unchanged":3},"full_linux":"HOLD","production_symbols_replaced":0}
    a.output.write_text(json.dumps(report,indent=2,sort_keys=True)+"\n");print(json.dumps({k:report[k] for k in ("valid_rows_by_export","original_c_comparisons","original_count_at_size_rows","original_partial_bytes_at_size_rows","original_no_delimiter_access_rows","original_signed_wrap_minimum_minus_zero_rows")}))
if __name__=="__main__":main()
