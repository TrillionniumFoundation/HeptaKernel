#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exact supplied numerical projection and rounding for copied cputime arithmetic."""
import argparse,hashlib,json,random,struct
from fractions import Fraction
from pathlib import Path
from test_linux_sched_cputime_adjust_values_lp64_v1_native import ROOT,SRC,check,oracle,cref,model
from test_linux_sched_nice_values_v1_native import PIN,MAX,ERR,sha
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import objbuild,linked,export,call
N='linux_sched_cputime_adjust_values_lp64_v1'
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--build',type=Path,required=True)
    for n in ('cputime','pelt','fair'):p.add_argument('--'+n+'-original',type=Path,required=True)
    a=p.parse_args();b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not any(b.iterdir());co=a.compiler.resolve();assert sha(co.read_bytes())==PIN;check(a.cputime_original,a.pelt_original,a.fair_original)
    s=SRC.read_bytes();r=json.loads((ROOT/'validation/native-linux-sched-cputime-values-v1-20261224/receipt.json').read_text());objs=[objbuild(co,s,b,'cold-'+v) for v in ('a','b')];assert objs[0].read_bytes()==objs[1].read_bytes() and sha(s)==r['source_sha256'] and sha(objs[0].read_bytes())==r['native_object_sha256']
    libs=[linked([o],b,'link-'+str(i)) for i,o in enumerate(objs)];assert (b/'link-0.so').read_bytes()==(b/'link-1.so').read_bytes();fs=[export(l,N) for l in libs];cs=[oracle(b,'O0'),oracle(b,'O2'),oracle(b,'O1',True)]
    digest=hashlib.sha256();rows=0;low=high=inside=nearest_mismatch=wide=0
    rng=random.Random(0x7153);vectors=[(2,1,1,0,0),(0,1,10,5,0),(1,0,10,0,5),(0,0,10,2,4),(MAX-1,1,MAX,0,0)]
    for j in range(4096):
        st=rng.randrange(1<<64);ut=rng.randrange(MAX-st+1);rt=rng.randrange(1,MAX+1);ps=rng.randrange(rt);pu=rng.randrange(rt-ps)
        vectors.append((st,ut,rt,ps,pu))
    for row in vectors:
        st,ut,rt,ps,pu=row;assert ps+pu<rt and st+ut<=MAX
        R=Fraction(st*rt,st+ut) if st else Fraction(0) # zero/zero original first branch
        lower,upper=ps,rt-pu;proj=min(Fraction(upper),max(Fraction(lower),R));sv=proj.numerator//proj.denominator;want=(rt-sv,sv)
        assert model(*row)==(0,want) and all(cref(c,row)==want for c in cs) and all(call(f,row,2)==(0,want) for f in fs)
        assert lower<=sv<=upper and 0<=proj-sv<1
        unavoidable=abs(proj-R);assert abs(sv-R)<=unavoidable+1
        # Compare the closest integer in the feasible interval without changing original rounding.
        rn=(2*proj.numerator+proj.denominator)//(2*proj.denominator);assert lower<=rn<=upper
        assert abs(rn-R)<=abs(sv-R) and abs(sv-rn)<=1
        nearest_mismatch+=int(rn!=sv);wide+=int(st*rt>MAX)
        if R<lower:low+=1;assert sv==lower
        elif R>upper:high+=1;assert sv==upper
        else:inside+=1
        digest.update(struct.pack('<7Q',*row,*want));rows+=1
    assert model(2,1,1,0,0)==(0,(1,0)) # nearest feasible pair would be (0,1).
    # Early stale return precedes current raw-sum guard. No original undefined C evaluated on new rejected rows.
    stale=(MAX,MAX,7,3,4);assert model(*stale)==(0,(4,3)) and all(cref(c,stale)==(4,3) for c in cs) and all(call(f,stale,2)==(0,(4,3)) for f in fs);digest.update(struct.pack('<7Q',*stale,4,3));rows+=1
    bad=(MAX,MAX,8,3,4);assert model(*bad)==(ERR,None) and all(call(f,bad,2)==(ERR,None) for f in fs)
    report=dict(status='PASS',scope='ordinary supplied numerical ratio projection and original floor/clamp arithmetic, no actual process or scheduler state',comparison_cases=rows,lower_bound_projection_cases=low,upper_bound_projection_cases=high,interior_projection_cases=inside,nearest_integer_difference_cases=nearest_mismatch,wide_product_rows=wide,stale_precedence_witness=True,new_overflow_guard_refusal=True,source_sha256=sha(s),native_object_sha256=sha(objs[0].read_bytes()),compiler_sha256=PIN,full_upstream_verified=True,native_cold_objects_identical=True,linked_shared_cold_identical=True,transcript_sha256=digest.hexdigest(),live_scheduler_calls=0,deployment=False)
    (b/'receipt.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps(report,sort_keys=True))
if __name__=='__main__':main()
