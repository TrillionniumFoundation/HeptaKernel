#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exact finite coefficient-domain proof, no new C or native observations."""
import argparse,hashlib,importlib.util,json,struct
from pathlib import Path
from test_linux_sched_nice_values_v1_native import sha,blob,MAX
from test_linux_sched_supplied_fixp_degree_v1_native import ROOT,H,LOCK as DLOCK,model as degree_model,LO,HI
from test_linux_sched_supplied_fixp_rad_v1_native import M32,cases,math_model
PRIOR=ROOT/'validation/native-linux-sched-supplied-fixp-rad-v1-20261224/receipt.json'
def trunc(n,d):return (abs(n)//d)*(-1 if n<0 else 1)
def analytic(v1,dy,dx,tmp):
    if not dy:return True
    cap=HI-v1 if dy>0 else v1-LO
    return tmp*abs(dy)<dx*(cap+1)
def main():
    p=argparse.ArgumentParser();p.add_argument('--degree-bundle',type=Path,required=True);p.add_argument('--report',type=Path,required=True);a=p.parse_args()
    b=(a.degree_bundle/H).read_bytes();lock=json.loads(DLOCK.read_text());pin=lock['paths'][H];assert (sha(b),blob(b))==(pin['sha256'],pin['blob'])
    spec=importlib.util.spec_from_file_location('author',ROOT/'tools/author_linux_sched_supplied_fixp_degree_v1.py');author=importlib.util.module_from_spec(spec);spec.loader.exec_module(author);tab=author.values(b)
    prior=PRIOR.read_bytes();assert sha(prior)=='e445da4019c19034d1d968922110447d5eba83a0894a82b8533a92f85c758758';r=json.loads(prior)
    digest=hashlib.sha256();cases_count=rows_count=zero=negative=positive=dxplusbad=outer_safe=0;minimum=M32;maximum=0;dymax=0
    for degree in range(360):
        v1=degree_model(tab,degree,0);v2=degree_model(tab,degree+1,0);dy=v2-v1
        dymax=max(dymax,abs(dy));assert LO<=v1<=HI and LO<=v2<=HI
        for dx in range(1,729):
            rows_count+=1
            if dy==0:
                zero+=1;threshold=M32
            else:
                if dy>0:positive+=1;cap=HI-v1
                else:negative+=1;cap=v1-LO
                threshold=min(M32,(dx*(cap+1)-1)//abs(dy))
            minimum=min(minimum,threshold);maximum=max(maximum,threshold)
            test={0,dx,dx+1,M32,threshold}
            if threshold>0:test.add(threshold-1)
            if threshold<M32:test.add(threshold+1)
            assert analytic(v1,dy,dx,dx)
            if not analytic(v1,dy,dx,dx+1):dxplusbad+=1
            if threshold==M32:outer_safe+=1
            digest.update(struct.pack('<HHiiI',degree,dx,v1,dy,threshold))
            for tmp in sorted(test):
                wide=v1+trunc(tmp*dy,dx);actual=LO<=wide<=HI
                assert analytic(v1,dy,dx,tmp)==actual==(tmp<=threshold)
                digest.update(struct.pack('<IqB',tmp,wide,actual));cases_count+=1
    assert rows_count==360*728 and dymax==37478757 and dymax*M32<(1<<63)
    hist=hashlib.sha256();strict=wide_out=wrap=coswrap=nowrap_out=0;max_tmp_slack=0;example=None
    for raw,tp,mode in cases():
        wide,narrow,v1,v2,pwrap,cwrap=math_model(tab,raw,tp,mode)
        adjusted=(raw+tp//4)&M32 if mode else raw
        product=adjusted*360;deg=(product&M32)//tp;back=deg*tp//360;tmp=adjusted-back;dx=tp//360
        good=LO<=wide<=HI;assert analytic(v1,v2-v1,dx,tmp)==good
        if not pwrap:
            remainder=product-deg*tp
            assert 0<=remainder<tp and tmp==(remainder+359)//360 and tmp<=dx+1
            max_tmp_slack=max(max_tmp_slack,tmp-dx)
            if not good:
                nowrap_out+=1
                if example is None:example=dict(raw=raw,twopi=tp,mode=mode,normalized_degree=deg%360,tmp=tmp,dx=dx,v1=v1,v2=v2,wide=wide)
        strict+=good;wide_out+=not good;wrap+=pwrap;coswrap+=cwrap
        hist.update(struct.pack('<4Q',*(x&MAX for x in (wide,narrow,v1,v2))))
    assert hist.hexdigest()==r['transcript_sha256'] and strict==r['strict_result_rows'] and wide_out==r['implementation_defined_final_conversion_rows']
    assert wrap==r['u32_angle_times360_wrap_rows'] and coswrap==r['u32_cos_offset_wrap_rows']
    out=dict(status='PASS',scope='finite anonymous integer-period coefficient-domain mathematics only; no actual signal/navigation/control/device',coefficient_pairs=rows_count,threshold_boundary_mathematical_checks=cases_count,positive_delta_pairs=positive,negative_delta_pairs=negative,zero_delta_pairs=zero,all_u32_tmp_safe_pairs=outer_safe,threshold_min=minimum,threshold_max=maximum,max_abs_delta=dymax,max_abs_product=dymax*M32,dx_plus_one_mathematically_out_of_s32_pairs=dxplusbad,domain_transcript_sha256=digest.hexdigest(),historical_rechecked_rows=strict+wide_out,historical_strict_rows=strict,historical_implementation_defined_rows=wide_out,historical_original_transcript_sha256=hist.hexdigest(),historical_no_product_wrap_outside_rows=nowrap_out,historical_no_product_wrap_max_tmp_minus_dx=max_tmp_slack,first_historical_no_product_wrap_outside_example=example,prior_receipt_sha256=sha(prior),new_native_calls=0,new_original_C_calls=0,unique_original_C_rows_claimed=False,live_kernel_calls=0,deployment=False)
    a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(out,indent=2,sort_keys=True)+'\n');print(json.dumps(out,sort_keys=True))
if __name__=='__main__':main()
