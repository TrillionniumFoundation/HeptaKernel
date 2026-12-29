#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Conditional supplied normalized numerical sum recurrence bound; no live scheduling."""
import argparse,ctypes as C,hashlib,json,random,struct
from pathlib import Path
from test_linux_sched_pelt_accumulate_values_lp64_v2_native import NAME as A,D,S,caller as acc_caller
from test_linux_sched_pelt_accumulate_values_lp64_v1_native import ROOT,checked,oracle as acc_oracle,cref as acc_cref,model as acc_model
from test_linux_sched_pelt_average_lp64_v2_native import NAME as V,PROVIDER as DIV,caller as avg_caller
from test_linux_sched_pelt_average_lp64_v1_native import check,oracle as avg_oracle,cref as avg_cref,model as avg_model
from test_linux_sched_pelt_segments_scalar_v1_native import caller as seg_caller
from test_linux_sched_pelt_decay_v1_native import model as decay,PIN,MAX,sha,run
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import objbuild,linked,export,call
Q=1024;M=47742;B=M-Q;E=47134
def upper(p):return (B+p)*Q+E
def excess(p,k,e):return decay((B+p)*Q+e,k)+(decay(Q-p,k)-decay(M,k))*Q
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--build',type=Path,required=True);p.add_argument('--pelt-original',type=Path,required=True);p.add_argument('--fair-original',type=Path,required=True);a=p.parse_args()
    b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not any(b.iterdir());co=a.compiler.resolve();assert sha(co.read_bytes())==PIN;checked(a.pelt_original,a.fair_original);check(a.pelt_original,a.fair_original)
    # Exhaustive mathematical finite-domain check; separate from native comparison count.
    # For k>=832 all three relevant fixed-table decays are zero by the earlier monotonicity proof.
    assert decay(upper(1023),832)==decay(M,832)==decay(Q,832)==0
    fd=hashlib.sha256();proof=0;mx=0
    for p0 in range(Q):
        for k in range(1,833):
            x=excess(p0,k,E);assert x<=E;mx=max(mx,x);proof+=1;fd.update(struct.pack('<q',x))
    assert proof==Q*832 and mx==E
    assert excess(884,1,E-1)==E # one-smaller common slack is not closed under actual copied recurrence
    objs={};ids={}
    specs=[(A,acc_caller,'pelt-accumulate-v2'),(V,avg_caller,'pelt-average-v2'),(D,objbuild,'pelt-decay-scalar-v1'),(S,seg_caller,'pelt-segments-scalar-v1'),(DIV,objbuild,None)]
    for n,build,folder in specs:
        src=(ROOT/'src'/(n+'.hepta')).read_bytes();pair=[build(co,src,b,n+'-'+v) for v in ('a','b')];assert pair[0].read_bytes()==pair[1].read_bytes();objs[n]=pair;ids[n]={'source':sha(src),'object':sha(pair[0].read_bytes())}
        if folder:
            r=json.loads((ROOT/'validation'/('native-linux-sched-'+folder+'-20261224')/'receipt.json').read_text());assert ids[n]=={'source':r['source_sha256'],'object':r['native_object_sha256']}
        else:assert ids[n]=={'source':'726b9ac0e2dbb711e07231ee31f8366cdf2900a45e4c215246b7dd2d64b8cca3','object':'a254342e1c71929cb493e01085b1875755cb09fcc3d22613dc1885b4ac1cff3b'}
    libs=[linked([objs[n][i] for n,_,_ in specs],b,'link-'+str(i)) for i in range(2)];assert (b/'link-0.so').read_bytes()==(b/'link-1.so').read_bytes()
    fs=[(export(l,A),export(l,V)) for l in libs]
    ab=b/'acc';ab.mkdir();vb=b/'avg';vb.mkdir()
    ac=[acc_oracle(ab,o) for o in ('O0','O2')];vc=[avg_oracle(vb,o) for o in ('O0','O2')]
    for pp,cc in [(ab,ac),(vb,vc)]:
        so=pp/'ubsan.so';run(['gcc','-Wall','-Wextra','-Werror','-O1','-fsanitize=undefined','-fno-sanitize-recover=undefined','-shared','-fPIC',pp/'O0.c','-o',so]);f=C.CDLL(str(so)).oracle;f.argtypes=cc[0].argtypes;f.restype=None;cc.append(f)
    digest=hashlib.sha256();native_cases=0
    def one(row):
        nonlocal native_cases
        rc,out=acc_model(*row);assert not rc and all(acc_cref(c,row)==out for c in ac)
        periods,l,r,u,p0=out;ar=(1,l,r,u,p0);rc,avg=avg_model(*ar);assert not rc and all(avg_cref(c,ar)==avg for c in vc)
        for f,g in fs:assert call(f,row,5)==(0,out) and call(g,ar,4)==(0,avg)
        native_cases+=1;digest.update(struct.pack('<17Q',*row,*out,*avg));return out,avg
    # Real prior outputs feed next copied input: strict nominal 1024 average is not an invariant.
    p0=44;l=B+p0;r=(B+p0)*Q;u=r
    crossing=None
    for j in range(1,513):
        out,avg=one((Q,p0,l,r,u,1,1,1));_,l,r,u,p0=out
        assert u<=upper(p0) and avg[-1]<=1025
        if avg[-1]>1024 and crossing is None:crossing=[j,p0,u,avg[-1]]
    assert crossing==[224,44,47931050,1025]
    # Both sides of the least common additive slack, with copied initial values.
    p0=884
    out,avg=one((Q,p0,0,0,(B+p0)*Q+E-1,1,1,1));assert out[3]==upper(p0)
    out,avg=one((Q,p0,0,0,upper(p0),1,1,1));assert out[3]<=upper(p0)
    rng=random.Random(0x009d);rows=[]
    for p0 in (0,1,44,884,1023):
        for k in (0,1,2,480,831,832,833,2016,2017):
            for rem in (p0,1023):
                d=k*Q+rem-p0
                for running in (0,1):rows.append((d,p0,0,0,upper(p0),1,1,running))
    for j in range(1024):
        p0=rng.randrange(Q);k=rng.randrange(833);rem=rng.randrange(Q) if k else rng.randrange(p0,Q)
        rows.append((k*Q+rem-p0,p0,0,0,rng.randrange(upper(p0)+1),1,1,rng.randrange(2)))
    for row in rows:
        out,avg=one(row);assert out[3]<=upper(out[4]) and avg[-1]<=1025
    report=dict(status='PASS',scope='conditional supplied numerical sum and quotient recurrence, no live scheduling, CPU, clock, or control',comparison_cases=native_cases,finite_integer_model_checks_separate=proof,finite_integer_proof_sha256=fd.hexdigest(),least_common_additive_slack=E,smaller_slack_witness=[884,1,E-1,E],normalized_util_sum_upper=upper(1023),normalized_quotient_upper=1025,strict_1024_counterexample_serial_step=crossing,provider_identities=ids,compiler_sha256=PIN,full_upstream_verified=True,native_cold_objects_identical=True,linked_shared_cold_identical=True,transcript_sha256=digest.hexdigest(),live_scheduler_calls=0,deployment=False)
    (b/'receipt.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps(report,sort_keys=True))
if __name__=='__main__':main()
