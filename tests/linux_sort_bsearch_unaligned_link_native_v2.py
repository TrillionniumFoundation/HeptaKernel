#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Same-ABI ordinary sort/search variants sharing actual pinned endian provider."""
from linux_string_native_v1 import C,P,U,MASK,INVALID,Guard,ROOT,COMPILER_SHA,sha
from linux_string_write_native_v1 import WriteGuard
from linux_ordinary_graph_builder_v2 import build_graph
from linux_string_move_native_v1 import native
import linux_sort_fixed64_native_v1 as sort
import linux_bsearch_fixed64_native_v1 as bsearch
import linux_unaligned_fixed_native_v1 as unaligned
import argparse,hashlib,json,struct,tempfile
from pathlib import Path
assert __debug__
SORT=ROOT/"src/linux_sort_fixed64_unaligned_link_v2.hepta";SEARCH=ROOT/"src/linux_bsearch_fixed64_unaligned_link_v2.hepta"
def load(p):return json.loads((ROOT/p).read_text())
def graph(comp,d,mutated=False):
    pins={}
    for file,key in (("compatibility/native-linux-sort-fixed64-v1-linux-source-lock.json","native_modules"),("compatibility/native-linux-unaligned-fixed-v1-linux-source-lock.json","native_modules")):
        pins.update({r["module"]:r for r in load(file)[key]})
    rows=[]
    for path in (SORT,SEARCH,sort.PAIR,unaligned.SRC):
        s=path.read_bytes();r=dict(module=path.stem,source=s,source_sha256=sha(s),object_sha256=sha(native(comp,s)))
        if path in (sort.PAIR,unaligned.SRC):assert (r["source_sha256"],r["object_sha256"])==(pins[path.stem]["source_sha256"],pins[path.stem]["object_sha256"])
        rows.append(r)
    source=unaligned.SRC.read_bytes();needle=b'l_ord:u64 = select(l_big,l_reverse,l_i)';assert source.count(needle)==1
    m={unaligned.SRC.stem:source.replace(needle,b'l_ord:u64 = select(l_big,l_i,l_reverse)')} if mutated else None
    f,r=build_graph(comp,rows,d,26,11,m);return f,r
def replay(f,d):
    name=lambda op:f["native_linux_"+op+"_v1"];results=[];brp=d/"br";brp.mkdir();brefs,_,_=bsearch.cbuild(brp)
    counts=[0,0];stream=hashlib.sha256();hits=misses=duplicates=unaligned_rows=0
    for vals,key,sign,end,pad in bsearch.corpus():
        data=struct.pack("<"+str(len(vals))+"Q",*vals);g=Guard(data,end,pad)
        try:
            want=bsearch.model(vals,key,sign);got=name("bsearch_"+("s" if sign else "u")+"64")(g.pointer,len(data),len(vals),key);assert got==want
            for r in brefs:
                orig=r[sign](g.pointer,len(vals),key);assert (orig-g.pointer if orig else MASK)==want
            counts[sign]+=1;hits+=want!=MASK;misses+=want==MASK;duplicates+=want!=MASK and vals.count(key)>1;unaligned_rows+=g.pointer%8!=0;stream.update(struct.pack("<Q",got))
        finally:g.close()
    old=load("validation/native-linux-bsearch-fixed64-v1-20261224/report.json")
    assert (counts,hits,misses,duplicates,unaligned_rows,stream.hexdigest())==([old["counts"]["u64"],old["counts"]["s64"]],old["counts"]["hits"],old["counts"]["misses"],old["counts"]["duplicate_hit_rows"],old["counts"]["unaligned_rows"],old["result_stream_sha256"])
    results.append(dict(profile="bsearch",native_calls=sum(counts),original_c_comparisons=3*sum(counts),result_stream_sha256=stream.hexdigest()))
    sp=d/"sort";sp.mkdir();srefs,_,_=sort.cbuild(sp);counts=[0,0];hits=misses=unaligned_rows=0;stream=hashlib.sha256()
    for vals,key,sign,end,pad in sort.corpus():
        n=len(vals);data=struct.pack("<"+str(n)+"Q",*vals);tail=b"tail" if n<8192 else b""
        expected=sorted(vals,key=lambda x:bsearch.order(x,sign));want=struct.pack("<"+str(n)+"Q",*expected)+tail;off=bsearch.model(expected,key,sign)
        x=WriteGuard(data+tail,end,pad);y=WriteGuard(data+tail,not end,pad);suffix=("s" if sign else "u")+"64"
        try:
            assert name("sort_"+suffix)(x.pointer,len(data+tail),n)==0;x.check(want)
            assert name("sort_bsearch_"+suffix)(y.pointer,len(data+tail),n,key)==off;y.check(want)
            for r,br in zip(srefs,brefs):
                for original in r[sign]:
                    z=WriteGuard(data+tail,end,pad)
                    try:
                        original(z.pointer,n);z.check(want)
                        hit=br[sign](z.pointer,n,key);assert (hit-z.pointer if hit else MASK)==off
                    finally:z.close()
            counts[sign]+=1;hits+=off!=MASK;misses+=off==MASK;unaligned_rows+=x.pointer%8!=0;stream.update(struct.pack("<Q",off)+want)
        finally:x.close();y.close()
    old=load("validation/native-linux-sort-fixed64-v1-20261224/report.json")
    assert (counts,hits,misses,unaligned_rows,stream.hexdigest())==([old["counts"]["u64"],old["counts"]["s64"]],old["counts"]["pair_hit_rows"],old["counts"]["pair_miss_rows"],old["counts"]["unaligned_sort_rows"],old["result_stream_sha256"])
    results.append(dict(profile="sort+typed_pair",native_calls=2*sum(counts),original_c_comparisons=12*sum(counts),result_stream_sha256=stream.hexdigest()))
    # Every exported provider profile has an actual linked observation,
    # including exact valid scalar 2^63 and unambiguous checked forms.
    up=d/"unaligned";up.mkdir();urefs,_,_=unaligned.cbuild(up);observations=0
    for e,w in unaligned.PROFILES:
        n=e+str(w);order="little" if e=="le" else "big";size=w//8;value=(1<<(w-1)) if w==64 else (1<<(w-1))+1
        data=b"!"+value.to_bytes(size,order);g=Guard(data,True);z=WriteGuard(data,True)
        try:
            assert name("get_unaligned_"+n)(g.pointer,len(data),1)==value
            assert name("put_unaligned_"+n)(z.pointer,len(data),1,value^1)==0;z.check(b"!"+(value^1).to_bytes(size,order))
            for r in urefs:
                reader,writer=r[n];assert reader(g.pointer+1)==value
                t=WriteGuard(data,True)
                try:writer(t.pointer+1,value^1);t.check(b"!"+(value^1).to_bytes(size,order))
                finally:t.close()
            observations+=2
            if w==64:
                b=WriteGuard(b"\x91"*8,True)
                try:assert name("get_unaligned_"+n+"_checked")(g.pointer,len(data),1,b.pointer,8)==0;b.check(value.to_bytes(8,"little"));observations+=1
                finally:b.close()
        finally:g.close();z.close()
    results.append(dict(profile="all_shared_unaligned_exports_boundary",native_calls=observations,original_c_comparisons=54))
    dead=Guard(b"",True)
    try:
        for n in ("u64","s64"):
            assert name("bsearch_"+n)(dead.base,0,0,1)==MASK
            assert name("sort_"+n)(dead.base,0,1)==0
            assert name("sort_bsearch_"+n)(dead.base,0,0,1)==MASK
            assert name("sort_bsearch_"+n)(dead.base,0,2,1)==INVALID
    finally:dead.close()
    return results
def negative(f):
    name=lambda op:f["native_linux_"+op+"_v1"];ordered=struct.pack("<2Q",1,256);g=Guard(ordered,True);a=WriteGuard(ordered,True);b=WriteGuard(ordered,True)
    try:
        get=name("bsearch_u64")(g.pointer,16,2,1);assert get!=0
        assert name("sort_u64")(a.pointer,16,2)==0;raw=C.string_at(a.pointer,16);assert raw!=ordered;a.check(raw)
        rc=name("sort_bsearch_u64")(b.pointer,16,2,1);raw2=C.string_at(b.pointer,16);assert raw2!=ordered and rc!=0;b.check(raw2)
        return dict(wrong_search_offset=get,wrong_sort_bytes=raw.hex(),wrong_pair_bytes=raw2.hex(),wrong_pair_offset=rc)
    finally:g.close();a.close();b.close()
def main():
    p=argparse.ArgumentParser();p.add_argument("compiler",type=Path);p.add_argument("output",type=Path);a=p.parse_args();comp=a.compiler.resolve();assert sha(comp.read_bytes())==COMPILER_SHA
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);g=d/"g";g.mkdir();f,b=graph(comp,g);results=replay(f,d)
        m=d/"m";m.mkdir();mf,mb=graph(comp,m,True);proof=negative(mf)
        good={r["module"]:r["object_sha256"] for r in b["modules"]};bad={r["module"]:r["object_sha256"] for r in mb["modules"]};assert [n for n in good if good[n]!=bad[n]]==[unaligned.SRC.stem]
        report={"status":"PASS","compiler_sha256":COMPILER_SHA,"scope":"ordinary fixed sort/search caller-owned bytes using actual shared endian provider; production HOLD","full_linux":"HOLD","production_symbols_replaced":0,"selected_mutually_exclusive_variants":[SORT.stem,SEARCH.stem],"historical_streams_identical":True,"graph":b,"replays":results,"native_calls":sum(x["native_calls"] for x in results),"original_c_comparisons":sum(x["original_c_comparisons"] for x in results),"compiled_wrong_endian_provider":{"proof":proof,"unchanged_other_objects":3,"wrong_provider_sha256":bad[unaligned.SRC.stem]}}
        a.output.write_text(json.dumps(report,indent=2,sort_keys=True)+"\n");print(json.dumps({k:report[k] for k in ("status","native_calls","original_c_comparisons")}))
if __name__=="__main__":main()
