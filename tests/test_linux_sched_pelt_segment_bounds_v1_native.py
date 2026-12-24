#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Finite-table proof of normalized supplied segment range/monotonicity."""
import argparse,ctypes as C,hashlib,json,random,re,struct
from pathlib import Path
from test_linux_sched_pelt_segments_v1_native import ROOT,verify,oracle,FIX,PIN,MAX,sha,run
from test_linux_sched_pelt_segments_scalar_v1_native import NAME,PROVIDER,typed,caller
from test_linux_sched_pelt_decay_v1_native import model as decay
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import objbuild,linked
M=47742;U=1024
def seg(p,d1,d3):return (M-decay(M,p)-U+decay(d1,p)+d3)&0xffffffff
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--build',type=Path,required=True);p.add_argument('--original',type=Path,required=True);a=p.parse_args()
    b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not any(b.iterdir());co=a.compiler.resolve();assert sha(co.read_bytes())==PIN;verify(a.original)
    assert re.search(rb'static u32 __accumulate_pelt_segments[\s\S]*?\n\}',(a.original/'pelt.c').read_bytes()).group(0)+b'\n'==(FIX/'segments.c').read_bytes()
    assert b'#define LOAD_AVG_MAX 47742' in (a.original/'sched-pelt.h').read_bytes()
    last=next(q for q in range(1,2017) if decay(M,q)==0);assert last==480 and decay(M,1)==M-U
    # Finite exhaustive integer proof for all normalized d1, all periods until saturation.
    # d3 is just the exact additive offset, and saturation for greater p follows decay monotonicity.
    dd=hashlib.sha256();checks=0
    for d in range(U+1):
        prev=0
        for q in range(1,last+1):
            v=seg(q,d,0);assert 0<=v<=M-U and prev<=v;prev=v;checks+=1;dd.update(struct.pack('<I',v))
        assert prev==M-U
    assert checks==(U+1)*last
    objs={};ids={}
    for n,build,folder in [(NAME,caller,'pelt-segments-scalar-v1'),(PROVIDER,objbuild,'pelt-decay-scalar-v1')]:
        src=(ROOT/'src'/(n+'.hepta')).read_bytes();pair=[build(co,src,b,n+'-'+v) for v in ('a','b')];assert pair[0].read_bytes()==pair[1].read_bytes();objs[n]=pair
        ids[n]={'source':sha(src),'object':sha(pair[0].read_bytes())};r=json.loads((ROOT/'validation'/('native-linux-sched-'+folder+'-20261224')/'receipt.json').read_text());assert ids[n]=={'source':r['source_sha256'],'object':r['native_object_sha256']}
    libs=[linked([objs[NAME][i],objs[PROVIDER][i]],b,'link-'+str(i)) for i in range(2)];assert (b/'link-0.so').read_bytes()==(b/'link-1.so').read_bytes();fs=[typed(l) for l in libs]
    cs=[oracle(b,o) for o in ('O0','O2')];ub=b/'ubsan.so';run(['gcc','-Wall','-Wextra','-Werror','-O1','-fsanitize=undefined','-fno-sanitize-recover=undefined','-shared','-fPIC',b/'O0.c','-o',ub]);uf=C.CDLL(str(ub)).oracle;uf.argtypes=[C.c_uint64,C.c_uint32,C.c_uint32];uf.restype=C.c_uint32;cs.append(uf)
    rng=random.Random(0x8837);digest=hashlib.sha256();cases=0
    rows=[(q,d,r) for q in range(1,last+1) for d in (0,1,511,1023,1024) for r in (0,1023)]
    rows += [(q,d,r) for q in (last+1,2016,2017,1<<32,MAX) for d in (0,U) for r in (0,U-1)]
    rows += [(rng.randrange(1,2048),rng.randrange(U+1),rng.randrange(U)) for _ in range(1024)]
    for q,d,r in rows:
        v=seg(q,d,r);assert 0<=v<=M-U+r<M
        assert all(f(q,d,r)==v for f in fs+cs)
        if q>=last:assert v==M-U+r
        digest.update(struct.pack('<4Q',q,d,r,v));cases+=1
    assert seg(0,0,0)==(1<<32)-1023
    assert all(f(0,0,0)==seg(0,0,0) for f in fs+cs);digest.update(struct.pack('<4Q',0,0,0,seg(0,0,0)));cases+=1
    report=dict(status='PASS',scope='ordinary supplied normalized segment arithmetic finite-table mathematical proof and actual native/C representative checks; no live scheduling',finite_model_proof_checks=checks,finite_model_proof_sha256=dd.hexdigest(),comparison_cases=cases,normalized_d1_range=[0,U],normalized_d3_range=[0,U-1],first_saturated_period=last,maximum_normalized_result=M-1,outside_domain_period_zero_result=seg(0,0,0),provider_identities=ids,compiler_sha256=PIN,full_upstream_verified=True,native_cold_objects_identical=True,linked_shared_cold_identical=True,transcript_sha256=digest.hexdigest(),live_scheduler_calls=0,deployment=False)
    (b/'receipt.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps(report,sort_keys=True))
if __name__=='__main__':main()
