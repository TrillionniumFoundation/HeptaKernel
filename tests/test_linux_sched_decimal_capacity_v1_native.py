#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exact capacity-edge evidence for supplied-only decimal pair and three fixed renderers."""
import argparse,ctypes as C,hashlib,json,random,subprocess
from pathlib import Path
from test_linux_sched_loadavg_decimal_values_v1_native import ROOT,N as OLD,D,T,NUM_SRC,NUM_OBJ,NUM_BLOB,DIV_SRC,DIV_OBJ,PIN,MAX,ERR,sha,blob,compile_hia,expected
from test_linux_sched_decimal_pair_chain_v1_native import P,L,V,pair_export,pair_call,render,prefix
from test_linux_sched_psi_decimal_values_v1_native import N as PSI,native as psi_native,expected as psi_expected
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import linked,export
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--build',type=Path,required=True);p.add_argument('--decimal-root',type=Path,required=True);a=p.parse_args()
    b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not any(b.iterdir());co=a.compiler.resolve();assert sha(co.read_bytes())==PIN
    num=(a.decimal_root/'src'/(T+'.hepta')).read_bytes();assert (sha(num),blob(num))==(NUM_SRC,NUM_BLOB)
    src={n:(ROOT/'src'/(n+'.hepta')).read_bytes() for n in (P,L,V,PSI,OLD,D)};src[T]=num;assert sha(src[D])==DIV_SRC
    dec='native_linux_num_to_str_at_v1';sym={P:{dec:2},L:{'native_'+P:3},V:{'native_'+P:2},PSI:{'native_'+P:3,dec:1},OLD:{dec:6},D:{},T:{'native_'+D:2}}
    ids={};objs={}
    for n,s in src.items():
        pair=[compile_hia(co,s,b,n+'-'+v,sym[n]) for v in ('a','b')];assert pair[0].read_bytes()==pair[1].read_bytes();objs[n]=pair;ids[n]={'source':sha(s),'object':sha(pair[0].read_bytes())}
    assert ids[D]['object']==DIV_OBJ and ids[T]['object']==NUM_OBJ
    for folder,ns in [('decimal-pair-chain-v1',(P,L,V,OLD,D,T)),('psi-decimal-values-v1',(PSI,P,D,T))]:
        r=json.loads((ROOT/'validation'/('native-linux-sched-'+folder+'-20261224')/'receipt.json').read_text());assert all(ids[n]==r['provider_identities'][n] for n in ns)
    libs=[linked([objs[n][i] for n in src],b,'link-'+str(i)) for i in range(2)];assert (b/'link-0.so').read_bytes()==(b/'link-1.so').read_bytes()
    pairs=[pair_export(l) for l in libs];v2s=[export(l,L) for l in libs];v1s=[export(l,OLD) for l in libs];ups=[export(l,V) for l in libs];ps=[export(l,PSI) for l in libs]
    numbers=sorted({0,1,MAX,*[10**i+j for i in range(20) for j in (-1,0,1) if 0<=10**i+j<=MAX]})
    digest=hashlib.sha256();cases=reject=0
    for n in numbers:
        for frac in (0,1,9,10,99):
            want=f'{n}.{frac:02d}'.encode();assert len(want)<=23
            for size,off in ((23,0),(24,1),(65535,65512),(65536,65513)):
                assert all(pair_call(f,n,frac,size,off)==(len(want),want) for f in pairs);cases+=1;digest.update(want)
    for size,off,frac in [(22,0,99),(65536,65514,99),(65536,65536,99),(65536,MAX,99),(65537,0,99),(65536,65513,100),(65536,65513,MAX)]:
        assert all(pair_call(f,MAX,frac,size,off)==(ERR,None) for f in pairs);reject+=1
    # True simultaneous maximum widths and output boundaries, including uptime exact fill.
    w=(MAX,99)*3;wu=(MAX,99)*2;wp=w+(MAX,)
    assert len(expected(w))==71 and len(prefix(wu))==48 and len(psi_expected(wp))==118
    rng=random.Random(0x4491);vectors=[w,(0,0)*3]+[tuple(rng.choice(numbers) if i%2==0 else rng.randrange(100) for i in range(6)) for _ in range(512)]
    for z in vectors:
        want=expected(z);u=prefix(z[:4]);q=z+(rng.choice(numbers),);v=psi_expected(q)
        for old,new,up,pf in zip(v1s,v2s,ups,ps):
            assert render(old,z,72)==render(new,z,72)==(len(want),want)
            assert render(up,z[:4],48)==(len(u),u)
            assert psi_native(pf,q)==(len(v),v)
        cases+=3;digest.update(want+b'\n'+u+v)
    for pf in ps:assert psi_native(pf,wp)==(118,psi_expected(wp))
    cases+=1
    # Removing one byte from exact-capacity view refuses before writing, even though many values would fit.
    for f,z,cap in [(v1s[0],w,72),(v2s[0],w,72),(ups[0],wu,48)]:
        assert render(f,z,cap-1)==(ERR,None);reject+=1
    assert psi_native(ps[0],wp,ol=127)==(ERR,None);reject+=1
    report=dict(status='PASS',scope='supplied numeric decimal capacity-edge proof checks; no actual state or proc',comparison_cases=cases,domain_shape_refusals=reject,decimal_power_boundary_values=len(numbers),maximum_pair_length=23,maximum_loadavg_length=71,maximum_uptime_length=48,maximum_psi_suffix_length=118,provider_identities=ids,compiler_sha256=PIN,native_cold_objects_identical=True,linked_shared_cold_identical=True,transcript_sha256=digest.hexdigest(),live_scheduler_calls=0,deployment=False)
    (b/'receipt.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps(report,sort_keys=True))
if __name__=='__main__':main()
