#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Original ordinary fixed-u64/s64 comparator bsearch profile; no generic callback ABI."""
from linux_string_native_v1 import C,P,U,MASK,INVALID,Guard,sha,ROOT,COMPILER_SHA,run
from linux_sized_strscpy_native_v1 import locked
from linux_string_move_native_v1 import native
from linux_ordinary_graph_builder_v2 import build_graph
import argparse,json,random,struct,hashlib,tempfile
from pathlib import Path
assert __debug__
SRC=ROOT/"src/linux_bsearch_fixed64_v1.hepta"
BASE=ROOT/"tests/linux_reference/bsearch_locked"
LOCK={"lib/bsearch.c":("9805ada1512a0d89f486899229b493ed80388a18ee4fe4ccf347a47f1245eb0e","bf86aa66f2b275798ae850e321a1a459d1a6bfab"),"include/linux/bsearch.h":("3923d8b820f5fa5049739d538b5ec0b651ba178fff0c2a1578c1b5052d74ace4","e66b711d091e92640e7b96eb62a1c8e58a131d4a")}
def cbuild(d):
    for p,(s,b) in LOCK.items():locked(BASE/p,s,b)
    shim=d/"linux";shim.mkdir()
    (shim/"types.h").write_text("#include <stddef.h>\n#include <stdint.h>\n#ifndef __always_inline\n#define __always_inline inline __attribute__((always_inline))\n#endif\ntypedef int (*cmp_func_t)(const void *,const void *);\n")
    (shim/"export.h").write_text("#define EXPORT_SYMBOL(x)\n")
    (shim/"kprobes.h").write_text("#define NOKPROBE_SYMBOL(x)\n")
    harness=d/"harness.c"
    harness.write_text('''#include <string.h>
#include <linux/bsearch.h>
static int cmp_u(const void *a,const void *b) {
    uint64_t x,y;
    memcpy(&x,a,8);memcpy(&y,b,8);
    return (x>y)-(x<y);
}
static int cmp_s(const void *a,const void *b) {
    int64_t x,y;
    memcpy(&x,a,8);memcpy(&y,b,8);
    return (x>y)-(x<y);
}
void *fixed_u(const void *base,size_t n,uint64_t key) { return bsearch(&key,base,n,8,cmp_u); }
void *fixed_s(const void *base,size_t n,uint64_t key) { return bsearch(&key,base,n,8,cmp_s); }
''')
    refs=[];reports=[]
    for opt in ("-O0","-O2","-O3"):
        p=d/(opt[2:]+".so")
        run("cc","-shared","-fPIC","-fno-builtin","-Dbsearch=original_bsearch",opt,"-I"+str(d),"-I"+str(BASE/"include"),str(BASE/"lib/bsearch.c"),str(harness),"-o",str(p))
        lib=C.CDLL(str(p));fns=[]
        for n in ("fixed_u","fixed_s"):
            f=getattr(lib,n);f.argtypes=[P,U,U];f.restype=P;fns.append(f)
        refs.append(fns);reports.append({"optimization":opt,"sha256":sha(p.read_bytes())})
    return refs,reports,sha(harness.read_bytes())
def hbuild(comp,d,source):
    rows=[dict(module=SRC.stem,source=source,source_sha256=sha(source),object_sha256=sha(native(comp,source)))]
    f,report=build_graph(comp,rows,d,2,0);return [f["native_linux_bsearch_"+n+"64_v1"] for n in ("u","s")],report
def order(x,sign):return x^(1<<63) if sign else x
def model(a,k,sign):
    lo,hi=0,len(a);key=order(k,sign)
    while lo<hi:
        mid=(lo+hi)//2;v=order(a[mid],sign)
        if v==key:return mid*8
        if v<key:lo=mid+1
        else:hi=mid
    return MASK
def corpus():
    rng=random.Random(24122492)
    seed=(0,1,2,3,7,8,127,128,255,256,(1<<31)-1,1<<31,(1<<32)-1,1<<32,(1<<63)-1,1<<63,(1<<63)+1,MASK-1,MASK)
    for sign in (False,True):
        for n in range(65):
            for layout in (0,1,2):
                a=sorted([seed[(i//4 if layout==0 else i if layout==1 else 3)%len(seed)] for i in range(n)],key=lambda x:order(x,sign))
                for k in (*seed,42,1<<62):yield a,k,sign,True,0
        for i in range(2000):
            n=rng.randrange(257);a=sorted([rng.choice(seed) if i%2 else rng.getrandbits(64) for _ in range(n)],key=lambda x:order(x,sign))
            key=rng.choice(a) if n and i%2 else rng.getrandbits(64)
            yield a,key,sign,bool(i&1),i%8
        for n in (511,512,513,4095,4096,4097,8191,8192):
            a=sorted([seed[i%len(seed)] for i in range(n)],key=lambda x:order(x,sign))
            for k in (*seed,1234):yield a,k,sign,True,0
def main():
    p=argparse.ArgumentParser();p.add_argument("compiler",type=Path);p.add_argument("output",type=Path);a=p.parse_args();comp=a.compiler.resolve();assert sha(comp.read_bytes())==COMPILER_SHA
    src=SRC.read_bytes();counts=[0,0];duplicates=hits=misses=nonaligned=0;stream=hashlib.sha256()
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);cd=d/"c";cd.mkdir();gd=d/"g";gd.mkdir();refs,creport,csha=cbuild(cd);f,hreport=hbuild(comp,gd,src)
        for values,key,sign,end,pad in corpus():
            data=struct.pack("<"+str(len(values))+"Q",*values);g=Guard(data,end,pad)
            try:
                want=model(values,key,sign);got=f[sign](g.pointer,len(data),len(values),key);assert got==want
                for r in refs:
                    orig=r[sign](g.pointer,len(values),key);assert (orig-g.pointer if orig else MASK)==want,(values[:20],key,sign,want,orig)
                counts[sign]+=1;hits+=want!=MASK;misses+=want==MASK;duplicates+=want!=MASK and values.count(key)>1;nonaligned+=g.pointer%8!=0
                stream.update(struct.pack("<Q",got))
            finally:g.close()
        dead=Guard(b"",True);zero=invalid=0
        try:
            for sign in (False,True):
                for extent in (0,1,65536,MASK):
                    assert f[sign](dead.base,extent,0,123)==MASK
                    assert all(not r[sign](dead.base,0,123) for r in refs);zero+=1
                for extent,count in ((0,1),(7,1),(8,2),(65537,1),(65536,8193),(65536,MASK)):
                    assert f[sign](dead.base,extent,count,123)==INVALID;invalid+=1
        finally:dead.close()
        # Wrong right-half count makes [1,2] key 3 inspect one-past if
        # it drops the original decrement. Instead mutate the comparison
        # direction and witness exact wrong miss in a safe ordinary case.
        needle=b'cs_right:bool = compare.gt(cs_key,cs_value)';assert src.count(needle)==1
        md=d/"wrong";md.mkdir();mf,mreport=hbuild(comp,md,src.replace(needle,b'cs_right:bool = compare.lt(cs_key,cs_value)'))
        data=struct.pack("<5Q",1,2,3,4,5);g=Guard(data,True)
        try:
            for sign in (False,True):
                assert mf[sign](g.pointer,len(data),5,5)==MASK
                assert f[sign](g.pointer,len(data),5,5)==32==model([1,2,3,4,5],5,sign)
        finally:g.close()
    report={"status":"PASS","scope":"ordinary sorted caller byte array fixed-u64/s64 comparator profile, exact duplicate pivot offset; no generic arbitrary callback ABI or kernel integration","linux_revision":"7595a62d45ee1a2297eafa5f2ef5d0a45142d84d","original_locks":{p:dict(sha256=s,git_blob=b) for p,(s,b) in LOCK.items()},"compiler_sha256":COMPILER_SHA,"source_sha256":sha(src),"counts":{"u64":counts[0],"s64":counts[1],"hits":hits,"misses":misses,"duplicate_hit_rows":duplicates,"unaligned_rows":nonaligned,"original_empty_noaccess":zero,"adapter_noaccess_refusals":invalid},"original_c_comparisons":3*(sum(counts)+zero),"result_stream_sha256":stream.hexdigest(),"original_builds":creport,"original_fixed_comparator_harness_sha256":csha,"graph":hreport,"compiled_wrong_direction_negative":mreport["linked_sha256"],"full_linux":"HOLD","production_symbols_replaced":0}
    a.output.write_text(json.dumps(report,indent=2,sort_keys=True)+"\n");print(json.dumps(report["counts"]))
if __name__=="__main__":main()
