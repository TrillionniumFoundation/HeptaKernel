#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Copied min/max invariants and affine counterexample scaling on coherent finite streams."""
import argparse,hashlib,json,random,struct
from pathlib import Path
from test_linux_sched_nice_values_v1_native import sha,PIN
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import objbuild,linked,export,call
from test_linux_sched_win_minmax_copy_v1_native import check,oracle,cref,model,SRC,NAME,LOCK,M32
ROOT=Path(__file__).resolve().parents[1]
R=ROOT/'validation/native-linux-sched-win-minmax-v1-20261224/receipt.json'
SERIAL=ROOT/'validation/native-linux-sched-win-minmax-serial-v1-20261224/receipt.json'
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--build',type=Path,required=True);p.add_argument('--original',type=Path)
    a=p.parse_args();b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not any(b.iterdir())
    compiler=a.compiler.resolve();assert sha(compiler.read_bytes())==PIN;check(a.original)
    src=SRC.read_bytes();r=json.loads(R.read_text());serial=json.loads(SERIAL.read_text())
    assert r['status']==serial['status']=='PASS' and sha(src)==r['source_sha256']==serial['source_sha256'] and sha(LOCK.read_bytes())==r['source_lock_sha256']
    objs=[objbuild(compiler,src,b,'cold-'+v) for v in ('a','b')]
    assert objs[0].read_bytes()==objs[1].read_bytes() and sha(objs[0].read_bytes())==r['native_object_sha256']
    libs=[linked([o],b,'linked-'+str(i)) for i,o in enumerate(objs)];assert (b/'linked-0.so').read_bytes()==(b/'linked-1.so').read_bytes()
    fs=[export(l,NAME) for l in libs];cs=[oracle(b,opt,san) for opt,san in [('O0',False),('O2',False),('O1',True)]]
    digest=hashlib.sha256();steps=streams=0;wrap=0;approx_differ=0
    def replay(mode,win,times,vals):
        nonlocal steps,streams,wrap,approx_differ
        assert times[0]==0 and all(x<=y for x,y in zip(times,times[1:])) and times[-1]<1<<32 and all(0<=v<=M32 for v in vals)
        streams+=1;start=M32-50;initial=(start,vals[0])*3
        states=[initial]*len(fs);cstates=[initial]*len(cs);pystate=initial;outputs=[]
        for i,(tm,v) in enumerate(zip(times[1:],vals[1:]),1):
            t=(start+tm)&M32;wrap+=int(start+tm>M32);steps+=1
            args=(mode,win,t,v);want=model(args+pystate)[1];pystate=want[1:]
            for j,f in enumerate(fs):
                rc,o=call(f,args+states[j],7,skew=i%8);assert rc==0 and o==want;states[j]=o[1:]
            for j,c in enumerate(cs):
                o=cref(c,args+cstates[j]);assert o==want;cstates[j]=o[1:]
            pairs=[tuple(want[z:z+2]) for z in (1,3,5)]
            logical=[(q-start)&M32 for q,_ in pairs];values=[v for _,v in pairs]
            assert logical==sorted(logical)
            assert values==sorted(values,reverse=bool(mode))
            full=[(q,x) for q,x in zip(times[:i+1],vals[:i+1]) if tm-q<=win]
            assert all((q,x) in full for q,x in zip(logical,values))
            exact=(max if mode else min)(x for _,x in full)
            assert (want[0]<=exact if mode else want[0]>=exact)
            approx_differ+=int(want[0]!=exact);outputs.append((want,exact))
            digest.update(struct.pack('<12Q',*args,*want,exact))
        return outputs
    scaled=[]
    for w in serial['approximation_witnesses']:
        mode=w['mode'];win=w['window'];times=w['timestamps_unwrapped'];vals=w['values']
        original=replay(mode,win,times,vals)
        k=M32//max(vals);shift=M32-k*max(vals)  # positive scale and maximal safe shift
        transformed=replay(mode,win,times,[k*x+shift for x in vals])
        for (base,ex),(out,sx) in zip(original,transformed):
            assert all(out[i]==base[i]*k+shift for i in (0,2,4,6))
            assert all(out[i]==base[i] for i in (1,3,5)) and sx==ex*k+shift
        approx,exact=transformed[-1][0][0],transformed[-1][1]
        assert abs(approx-exact)==w['gap']*k
        scaled.append({'label':w['label'],'scale':k,'shift':shift,'approximate':approx,'exact':exact,'gap':abs(approx-exact)})
    rng=random.Random(0x3e1)
    for mode in (0,1):
        for _ in range(64):
            t=[0]
            for j in range(31):t.append(t[-1]+rng.randrange(8))
            vals=[rng.randrange(1<<32) for j in t]
            replay(mode,rng.choice((0,1,4,8,16,32,64,M32)),t,vals)
    assert scaled[0]['gap']==46684427 and scaled[1]['gap']==244032230
    report={'status':'PASS','scope':'finite supplied coherent mathematical filter invariant and affine witness replay only; no live clock/network/kernel',
      'coherent_streams':streams,'serial_steps':steps,'wrapped_timestamp_steps':wrap,'observed_approximation_difference_steps':approx_differ,
      'time_order_holds_every_tested_step':True,'value_order_holds_every_tested_step':True,'all_samples_present_in_exact_window_every_tested_step':True,
      'one_sided_extremum_holds_every_tested_step':True,'scaled_witnesses':scaled,'historical_overlap_explicit':True,
      'native_cold_objects_identical':True,'linked_shared_cold_identical':True,'source_sha256':sha(src),'native_object_sha256':sha(objs[0].read_bytes()),
      'base_receipt_sha256':sha(R.read_bytes()),'serial_receipt_sha256':sha(SERIAL.read_bytes()),'linked_shared_sha256':sha((b/'linked-0.so').read_bytes()),
      'compiler_sha256':PIN,'full_upstream_verified':bool(a.original),'transcript_sha256':digest.hexdigest(),'live_scheduler_calls':0,'deployment':False}
    (b/'receipt.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps(report,sort_keys=True))
if __name__=='__main__':main()
