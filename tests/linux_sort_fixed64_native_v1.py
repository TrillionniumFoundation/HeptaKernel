#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Ordinary fixed scalar sort and real HIA sort/search composition."""
from linux_string_native_v1 import C,P,U,MASK,INVALID,Guard,ROOT,COMPILER_SHA,sha,run
from linux_string_write_native_v1 import WriteGuard
from linux_sized_strscpy_native_v1 import locked
from linux_ordinary_graph_builder_v2 import build_graph
from linux_string_move_native_v1 import native
import linux_bsearch_fixed64_native_v1 as bs
import argparse,json,struct,hashlib,random,tempfile
from pathlib import Path
assert __debug__
SRC=ROOT/"src/linux_sort_fixed64_v1.hepta"
PAIR=ROOT/"src/linux_sort_bsearch_pair_v1.hepta"
BASE=ROOT/"tests/linux_reference/sort_locked"
LOCK={"lib/sort.c":("170c3d659431e12106045d72228e0998006a7b5f7e1be6737ef2658554f870b6","52363995ccc5cc74e7d5153242c6bbeaa52a2115"),"include/linux/sort.h":("b86790fb965405059e4baed4d2eeba60774fb0d99e727d5fb8f3a82df5d34d97","c01ef804a0eb2156f85a7f3f3481277025bdec42")}
def cbuild(d):
    for p,(s,b) in LOCK.items():locked(BASE/p,s,b)
    shim=d/"linux";shim.mkdir()
    (shim/"types.h").write_text('''#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>
typedef uint32_t u32;
typedef uint64_t u64;
typedef int (*cmp_func_t)(const void *,const void *);
typedef void (*swap_func_t)(void *,void *,int);
typedef int (*cmp_r_func_t)(const void *,const void *,const void *);
typedef void (*swap_r_func_t)(void *,void *,int,const void *);
#define __attribute_const__ __attribute__((const))
#ifndef __always_inline
#define __always_inline inline __attribute__((always_inline))
#endif
''')
    (shim/"export.h").write_text("#define EXPORT_SYMBOL(x)\n")
    # If either supposedly non-scheduling path reaches this stub, fail.
    (shim/"sched.h").write_text("#include <stdlib.h>\n#define cond_resched() abort()\n")
    src=d/"harness.c";src.write_text('''#include <string.h>
#include <linux/sort.h>
static int cmp_u(const void *a,const void *b) {
    uint64_t x,y;memcpy(&x,a,8);memcpy(&y,b,8);return cmp_int(x,y);
}
static int cmp_s(const void *a,const void *b) {
    int64_t x,y;memcpy(&x,a,8);memcpy(&y,b,8);return cmp_int(x,y);
}
static int cmp_ur(const void *a,const void *b,const void *unused) {return cmp_u(a,b);}
static int cmp_sr(const void *a,const void *b,const void *unused) {return cmp_s(a,b);}
void sort_u(void *a,size_t n) {sort(a,n,8,cmp_u,NULL);}
void sort_s(void *a,size_t n) {sort(a,n,8,cmp_s,NULL);}
void sort_ur(void *a,size_t n) {sort_r(a,n,8,cmp_ur,NULL,NULL);}
void sort_sr(void *a,size_t n) {sort_r(a,n,8,cmp_sr,NULL,NULL);}
''')
    refs=[];reports=[]
    for opt in ("-O0","-O2","-O3"):
        so=d/(opt[2:]+".so")
        # Fixed-width aligned words or explicit byte fallback for
        # unaligned input, with kernel-like no-strict-aliasing.
        run("cc","-shared","-fPIC","-fno-builtin","-fno-strict-aliasing","-DCONFIG_64BIT=1",opt,"-I"+str(d),"-I"+str(BASE/"include"),str(BASE/"lib/sort.c"),str(src),"-o",str(so))
        lib=C.CDLL(str(so));profiles=[]
        for names in (("sort_u","sort_ur"),("sort_s","sort_sr")):
            fns=[]
            for name in names:
                f=getattr(lib,name);f.argtypes=[P,U];f.restype=None;fns.append(f)
            profiles.append(fns)
        refs.append(profiles);reports.append({"optimization":opt,"sha256":sha(so.read_bytes())})
    return refs,reports,sha(src.read_bytes())
def hbuild(comp,d,mutated=None):
    rows=[]
    bs_lock=json.loads((ROOT/"compatibility/native-linux-bsearch-fixed64-v1-linux-source-lock.json").read_text())["candidate_modules"][0]
    for p in (SRC,PAIR,bs.SRC):
        source=p.read_bytes()
        row=dict(module=p.stem,source=source,source_sha256=sha(source),object_sha256=sha(native(comp,source)))
        if p==bs.SRC:assert row["source_sha256"]==bs_lock["source_sha256"] and row["object_sha256"]==bs_lock["object_sha256"]
        rows.append(row)
    f,r=build_graph(comp,rows,d,6,4,mutated)
    return {"sort":[f["native_linux_sort_"+n+"64_v1"] for n in ("u","s")],"pair":[f["native_linux_sort_bsearch_"+n+"64_v1"] for n in ("u","s")]},r
def corpus():
    rng=random.Random(24122493);seed=[0,1,2,3,4,7,8,15,255,256,(1<<32)-1,1<<32,(1<<63)-1,1<<63,(1<<63)+1,MASK-1,MASK]
    for sign in (False,True):
        for n in range(65):
            x=[seed[i%len(seed)] for i in range(n)]
            for v in (x,x[::-1],[seed[7]]*n,rng.sample(x,len(x)) if n else []):
                yield v,seed[n%len(seed)],sign,True,0
        for i in range(700):
            n=rng.randrange(129);x=[rng.choice(seed) if i%2 else rng.getrandbits(64) for _ in range(n)]
            k=rng.choice(x) if n and i%2 else rng.getrandbits(64)
            yield x,k,sign,bool(i&1),i%8
        for n in (127,128,129,255,256,257,511,512,513,8191,8192):
            x=[seed[i%len(seed)] for i in range(n)];rng.shuffle(x)
            yield x,seed[7],sign,True,0
def main():
    p=argparse.ArgumentParser();p.add_argument("compiler",type=Path);p.add_argument("output",type=Path);a=p.parse_args();comp=a.compiler.resolve();assert sha(comp.read_bytes())==COMPILER_SHA
    counts=[0,0];hits=misses=unaligned=0;stream=hashlib.sha256()
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);cd=d/"c";cd.mkdir();bd=d/"b";bd.mkdir();gd=d/"g";gd.mkdir()
        refs,creport,csha=cbuild(cd);brefs,breport,bcsha=bs.cbuild(bd);f,hreport=hbuild(comp,gd)
        for data,key,sign,end,pad in corpus():
            n=len(data);old=struct.pack("<"+str(n)+"Q",*data)
            tail=b"tail" if n<8192 else b""
            expected=sorted(data,key=lambda x:bs.order(x,sign));want=struct.pack("<"+str(n)+"Q",*expected)+tail;off=bs.model(expected,key,sign)
            x=WriteGuard(old+tail,end,pad);y=WriteGuard(old+tail,not end,pad)
            try:
                assert f["sort"][sign](x.pointer,len(old+tail),n)==0;x.check(want)
                rc=f["pair"][sign](y.pointer,len(old+tail),n,key);assert rc==off,(data[:20],key,sign,rc,off);y.check(want)
                for r,br in zip(refs,brefs):
                    for original in r[sign]:
                        z=WriteGuard(old+tail,end,pad)
                        try:
                            original(z.pointer,n);z.check(want)
                            hit=br[sign](z.pointer,n,key);assert (hit-z.pointer if hit else MASK)==off
                        finally:z.close()
                counts[sign]+=1;hits+=off!=MASK;misses+=off==MASK;unaligned+=x.pointer%8!=0
                stream.update(struct.pack("<Q",off)+want)
            finally:x.close();y.close()
        dead=Guard(b"",True);noaccess=invalid=0
        try:
            for sign in (False,True):
                for count in (0,1):
                    for extent in (0,1,65536,MASK):
                        assert f["sort"][sign](dead.base,extent,count)==0
                        for r in refs:
                            for original in r[sign]:original(dead.base,count)
                        noaccess+=1
                for extent,count in ((0,2),(15,2),(16,3),(65536,8193),(65537,2),(65536,MASK)):
                    assert f["sort"][sign](dead.base,extent,count)==INVALID
                    assert f["pair"][sign](dead.base,extent,count,1)==INVALID;invalid+=2
                assert f["pair"][sign](dead.base,0,0,1)==MASK
                assert f["pair"][sign](dead.base,0,1,1)==INVALID
        finally:dead.close()
        source=SRC.read_bytes();needle=b'fp_reverse:bool = compare.gt(fp_cmp,fp_one)';assert source.count(needle)==1
        md=d/"wrong";md.mkdir();mf,mreport=hbuild(comp,md,{SRC.stem:source.replace(needle,b'fp_reverse:bool = const() {"value":false}')})
        good={r["module"]:r["object_sha256"] for r in hreport["modules"]};wrong={r["module"]:r["object_sha256"] for r in mreport["modules"]};assert [n for n in good if good[n]!=wrong[n]]==[SRC.stem]
        # Find a three-element final-pair witness using the same normal
        # paired entrypoint, comparing actual mutated bytes, then lock it.
        import itertools
        witness=None
        for vals in itertools.permutations([1,2,3]):
            old=struct.pack("<3Q",*vals);x=WriteGuard(old,True)
            try:
                rc=mf["pair"][0](x.pointer,24,3,1);actual=C.string_at(x.pointer,24)
                x.check(actual)
                if actual!=struct.pack("<3Q",1,2,3):
                    witness={"input":vals,"wrong_output":struct.unpack("<3Q",actual),"wrong_search_offset":rc};break
            finally:x.close()
        assert witness is not None
    report={"status":"PASS","scope":"ordinary fixed-width signed/unsigned caller sort and actual typed sort/bsearch value chain; original generic callback and scheduling variants HOLD","linux_revision":"7595a62d45ee1a2297eafa5f2ef5d0a45142d84d","original_locks":{p:dict(sha256=s,git_blob=b) for p,(s,b) in LOCK.items()},"compiler_sha256":COMPILER_SHA,"sort_source_sha256":sha(SRC.read_bytes()),"pair_source_sha256":sha(PAIR.read_bytes()),"counts":{"u64":counts[0],"s64":counts[1],"native_calls":2*sum(counts),"original_sort_comparisons":6*(sum(counts)+noaccess),"original_bsearch_comparisons":6*sum(counts),"pair_hit_rows":hits,"pair_miss_rows":misses,"unaligned_sort_rows":unaligned,"original_trivial_noaccess_rows":noaccess,"adapter_noaccess_refusals":invalid},"historical_bsearch_provider_exact":True,"original_sort_builds":creport,"original_bsearch_builds":breport,"original_sort_harness_sha256":csha,"original_bsearch_harness_sha256":bcsha,"result_stream_sha256":stream.hexdigest(),"graph":hreport,"compiled_wrong_sort_pair_negative":{"witness":witness,"other_module_objects_unchanged":2,"mutant_graph_sha256":mreport["linked_sha256"]},"full_linux":"HOLD","production_symbols_replaced":0}
    a.output.write_text(json.dumps(report,indent=2,sort_keys=True)+"\n");print(json.dumps(report["counts"]))
if __name__=="__main__":main()
