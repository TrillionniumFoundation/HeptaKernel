#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Cross-provider exact centisecond projection identity on ordinary supplied numbers."""
import argparse,hashlib,json,random,struct
from pathlib import Path
from types import SimpleNamespace
from test_linux_sched_proc_stat_ticks_chain_v1_native import ROOT,PROVIDER as TICKS,source_check,tick_oracle,TICK,PIN,MAX,sha
from test_linux_sched_proc_uptime_fields_lp64_v1_native import NAME as U,check,caller,oracle,cref,model,P
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import objbuild,linked,export,call
SEC=1000000000
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--build',type=Path,required=True);p.add_argument('--times-provider-root',type=Path,required=True);p.add_argument('--uptime-time-original',type=Path,required=True)
    for n in ('proc','time','math'):p.add_argument('--'+n+'-original',type=Path,required=True)
    a=p.parse_args();b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not any(b.iterdir());co=a.compiler.resolve();assert sha(co.read_bytes())==PIN
    ext,ts=source_check(a);dv=check(SimpleNamespace(proc_original=a.proc_original,time_original=a.uptime_time_original,math_original=a.math_original))
    src={U:(ROOT/'src'/(U+'.hepta')).read_bytes(),P:(ROOT/dv['source_path']).read_bytes(),'linux_times_values_v1':ts}
    objs={};ids={}
    for n,s in src.items():
        build=caller if n==U else objbuild
        pair=[build(co,s,b,n+'-'+v) for v in ('a','b')];assert pair[0].read_bytes()==pair[1].read_bytes();objs[n]=pair;ids[n]={'source':sha(s),'object':sha(pair[0].read_bytes())}
    assert ids[P]['object']==dv['object_sha256'] and ids['linux_times_values_v1']['object']==ext['object_sha256']
    r=json.loads((ROOT/'validation/native-linux-sched-proc-uptime-fields-v1-20261224/receipt.json').read_text());assert ids[U]=={'source':r['source_sha256'],'object':r['native_object_sha256']}
    libs=[linked([objs[n][i] for n in src],b,'link-'+str(i)) for i in range(2)];assert (b/'link-0.so').read_bytes()==(b/'link-1.so').read_bytes();fs=[(export(l,U),export(l,TICKS)) for l in libs]
    cs=[oracle(b,o,s) for o,s in [('O0',False),('O2',False),('O1',True)]];ts=[tick_oracle(b,o,s) for o,s in [('O0',False),('O2',False),('O1',True)]]
    rng=random.Random(0x1c81);digest=hashlib.sha256();cases=0
    vals=[0,1,MAX,MAX-1,1<<63]
    vals += [base+j*TICK+off for base in (0,SEC,MAX//SEC*SEC-SEC) for j in range(100) for off in (-1,0,1) if 0<=base+j*TICK+off<=MAX]
    vals += [rng.randrange(1<<64) for _ in range(2048)]
    for v in vals:
        s,ns=divmod(v,SEC);row=(s,ns,v);rc,w=model(row);assert rc==0
        want=v//TICK;assert SEC==100*TICK and 100*w[0]+w[1]==100*w[2]+w[3]==want
        assert all(cref(c,row)==w for c in cs) and all(t(v)==want for t in ts)
        for f,g in fs:assert call(f,row,4)==(0,w) and call(g,(v,),1)==(0,(want,))
        cases+=1;digest.update(struct.pack('<8Q',*row,*w,want))
    # A supplied signed-seconds bit pattern displayed as unsigned is not a normalized
    # total-nanoseconds input, so no universal equality with wrapped scalar conversion.
    s=MAX;ns=0;row=(s,ns,0);rc,w=model(row);assert rc==0 and all(cref(c,row)==w for c in cs)
    v=(s*SEC+ns)&MAX;wanted=v//TICK
    for f,g in fs:assert call(f,row,4)==(0,w) and call(g,(v,),1)==(0,(wanted,))
    assert 100*w[0]+w[1]!=wanted;digest.update(struct.pack('<8Q',*row,*w,wanted))
    report=dict(status='PASS',scope='ordinary supplied centisecond quotient decomposition and independent USER_HZ provider equality, no actual clocks or system state',comparison_cases=cases+1,normalized_equivalence_cases=cases,outside_normalized_seconds_witness=dict(seconds_raw=s,wrapped_total_ns=v,uptime_fields=list(w[:2]),scalar_ticks=wanted),provider_identities=ids,compiler_sha256=PIN,full_upstream_verified=True,native_cold_objects_identical=True,linked_shared_cold_identical=True,transcript_sha256=digest.hexdigest(),live_scheduler_calls=0,deployment=False)
    (b/'receipt.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps(report,sort_keys=True))
if __name__=='__main__':main()
