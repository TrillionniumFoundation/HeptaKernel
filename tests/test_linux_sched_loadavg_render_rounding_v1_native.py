#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exact decimal rounding analysis of ordinary supplied fixed-point display values."""
import argparse,hashlib,json
from pathlib import Path
from test_linux_sched_loadavg_decimal_values_v1_native import ROOT,F,D,T,NUM_SRC,NUM_BLOB,DIV_SRC,PIN,MAX,sha,blob,compile_hia,expected,check,oracle,cref,model
from test_linux_sched_decimal_pair_chain_v1_native import P,L,render
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import linked,export,call
Q=2048;B=MAX//Q
def cents(v):return 100*(v+10)//Q
def nearest(v):return (100*v+1024)//Q
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--build',type=Path,required=True);p.add_argument('--decimal-root',type=Path,required=True);p.add_argument('--original',type=Path,required=True);a=p.parse_args()
    b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not any(b.iterdir());co=a.compiler.resolve();assert sha(co.read_bytes())==PIN;check(a.original)
    misses=[];ties=[];mx=0
    for r in range(Q):
        x,y=cents(r),nearest(r)
        rem=100*r%Q
        assert x==y-int(1024<=rem<1048)
        if x!=y:misses.append(r)
        if rem==1024:ties.append(r)
        mx=max(mx,abs(x*Q-100*r))
    assert len(misses)==24 and len(ties)==4 and mx==1044
    num=(a.decimal_root/'src'/(T+'.hepta')).read_bytes();assert (sha(num),blob(num))==(NUM_SRC,NUM_BLOB)
    src={n:(ROOT/'src'/(n+'.hepta')).read_bytes() for n in (F,P,L,D)};src[T]=num;assert sha(src[D])==DIV_SRC
    syms={F:{},P:{'native_linux_num_to_str_at_v1':2},L:{'native_'+P:3},D:{},T:{'native_'+D:2}}
    objs={};ids={}
    for n,s in src.items():
        pair=[compile_hia(co,s,b,n+'-'+v,syms[n]) for v in ('a','b')];assert pair[0].read_bytes()==pair[1].read_bytes();objs[n]=pair;ids[n]={'source':sha(s),'object':sha(pair[0].read_bytes())}
    r=json.loads((ROOT/'validation/native-linux-sched-decimal-pair-chain-v1-20261224/receipt.json').read_text());assert all(ids[n]==r['provider_identities'][n] for n in src)
    libs=[linked([objs[n][i] for n in src],b,'link-'+str(i)) for i in range(2)];assert (b/'link-0.so').read_bytes()==(b/'link-1.so').read_bytes()
    fs=[(export(l,F),export(l,L)) for l in libs];cs=[oracle(b,o,s) for o,s in [('O0',False),('O2',False),('O1',True)]]
    digest=hashlib.sha256();cases=0;matched_miss=0
    rows=[(r, (1<<32)*Q+r, (B-1)*Q+r) for r in range(Q)]
    for x in rows:
        assert all(v<=MAX-10 for v in x)
        want=model(x);assert all(cref(f,x)==want for f in cs)
        for j,v in enumerate(x):assert 100*want[2*j]+want[2*j+1]==cents(v)
        assert all(call(f,x,6)==(0,want) and render(g,want,72)==(len(expected(want)),expected(want)) for f,g in fs)
        matched_miss+=int(cents(x[0])!=nearest(x[0]));digest.update(expected(want)+b'\n');cases+=1
    assert matched_miss==24
    # Original unsigned offset wrap differs sharply from unwrapped decimal rounding; keep explicit.
    for v in range(MAX-10,MAX+1):
        x=(v,v,v);want=model(x);assert all(cref(f,x)==want for f in cs)
        assert all(call(f,x,6)==(0,want) and render(g,want,72)==(len(expected(want)),expected(want)) for f,g in fs)
        assert 100*want[0]+want[1]==100*((v+10)&MAX)//Q
        if v>MAX-10:assert want==(0,0,0,0,0,0)
        digest.update(expected(want)+b'\n');cases+=1
    report=dict(status='PASS',scope='ordinary supplied fixed-point decimal rounding arithmetic and wrap boundary, no proc or live state',comparison_cases=cases,complete_residue_classes=2048,three_distinct_whole_parts_per_residue=True,nearest_half_up_disagreement_residues=misses,exact_half_tie_residues=ties,max_absolute_error_cents_numerator=mx,max_absolute_error_cents_denominator=Q,offset_wrap_boundary_cases=11,provider_identities=ids,compiler_sha256=PIN,full_upstream_verified=True,native_cold_objects_identical=True,linked_shared_cold_identical=True,transcript_sha256=digest.hexdigest(),live_scheduler_calls=0,deployment=False)
    (b/'receipt.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps(report,sort_keys=True))
if __name__=='__main__':main()
