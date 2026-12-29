#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Actual copied serial min/max state feedback and finite exact-window comparison."""
import argparse,hashlib,itertools,json,struct
from pathlib import Path
from test_linux_sched_nice_values_v1_native import sha,PIN
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import objbuild,linked,export,call
from test_linux_sched_win_minmax_copy_v1_native import check,oracle,cref,model,SRC,NAME,LOCK,M32
ROOT=Path(__file__).resolve().parents[1]
RECEIPT=ROOT/'validation/native-linux-sched-win-minmax-v1-20261224/receipt.json'
def streams():
    for mode in (0,1):
        for win in (0,1,2,3):
            for vals in itertools.product(range(3),repeat=4):
                for increments in itertools.product(range(2),repeat=3):
                    times=[0]
                    for inc in increments:times.append(times[-1]+inc)
                    yield mode,win,times,vals,'exhaustive'
    yield 0,16,[0,4,7,11,15,19],[14,33,57,92,34,39],'witness_min'
    yield 1,32,[0,4,8,12,14,15,17,19,21,24,28,32,36,39,40,44,46,47,49,53],[35,35,67,76,54,55,88,38,39,84,35,42,52,1,78,71,47,79,1,57],'witness_max'
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--build',type=Path,required=True);p.add_argument('--original',type=Path)
    a=p.parse_args();b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not any(b.iterdir())
    compiler=a.compiler.resolve();assert sha(compiler.read_bytes())==PIN;check(a.original)
    src=SRC.read_bytes();r=json.loads(RECEIPT.read_text());assert r['status']=='PASS' and sha(src)==r['source_sha256'] and sha(LOCK.read_bytes())==r['source_lock_sha256']
    objs=[objbuild(compiler,src,b,'cold-'+v) for v in ('a','b')]
    assert objs[0].read_bytes()==objs[1].read_bytes() and sha(objs[0].read_bytes())==r['native_object_sha256']
    libs=[linked([o],b,'linked-'+str(i)) for i,o in enumerate(objs)];assert (b/'linked-0.so').read_bytes()==(b/'linked-1.so').read_bytes()
    fs=[export(l,NAME) for l in libs];cs=[oracle(b,opt,san) for opt,san in [('O0',False),('O2',False),('O1',True)]]
    digest=hashlib.sha256();counts={'serial_streams':0,'serial_steps':0,'exact_small_domain_streams':0,'exact_small_domain_steps':0,'exact_small_domain_mismatches':0,'witness_steps':0,'witness_mismatches':0}
    records=[];max_gap=0;wrap_steps=0
    for mode,win,times,vals,label in streams():
        counts['serial_streams']+=1
        if label=='exhaustive':counts['exact_small_domain_streams']+=1
        start=M32-2
        initial=(start,vals[0])*3
        # Maintain independent prior samples originating from each actual
        # native call and each actual C call, plus the separate integer model.
        native_states=[initial for _ in fs];c_states=[initial for _ in cs];py_state=initial
        for step,(time,value) in enumerate(zip(times[1:],vals[1:]),1):
            timestamp=(start+time)&M32
            wrap_steps+=int(start+time>M32)
            row=(mode,win,timestamp,value)
            want=model(row+py_state)[1];py_state=want[1:]
            for i,f in enumerate(fs):
                status,out=call(f,row+native_states[i],7,skew=step%8);assert status==0 and out==want
                native_states[i]=out[1:]
            for i,c in enumerate(cs):
                out=cref(c,row+c_states[i]);assert out==want;c_states[i]=out[1:]
            # Exact retained-window reference has a different algorithm:
            # original minmax approximates it, retaining only three samples.
            window=[(q,v) for q,v in zip(times[:step+1],vals[:step+1]) if time-q<=win]
            exact=(min if mode==0 else max)(v for _,v in window)
            assert (want[1],want[2]) in [((start+q)&M32,v) for q,v in window]
            assert (want[0]>=exact if mode==0 else want[0]<=exact)
            gap=abs(want[0]-exact);max_gap=max(max_gap,gap)
            counts['serial_steps']+=1
            if label=='exhaustive':
                counts['exact_small_domain_steps']+=1;counts['exact_small_domain_mismatches']+=int(bool(gap))
            else:
                counts['witness_steps']+=1;counts['witness_mismatches']+=int(bool(gap))
                if gap:records.append({'label':label,'mode':mode,'window':win,'step':step,'timestamps_unwrapped':list(times[:step+1]),
                    'values':list(vals[:step+1]),'approximate':want[0],'exact':exact,'gap':gap})
            digest.update(struct.pack('<11Q',*row,*want))
    assert counts['exact_small_domain_streams']==5184 and counts['exact_small_domain_steps']==15552 and counts['exact_small_domain_mismatches']==0
    assert any(x['label']=='witness_min' and x['approximate']==34 and x['exact']==33 for x in records)
    assert any(x['label']=='witness_max' and x['approximate']==79 and x['exact']==84 for x in records)
    report={'status':'PASS','scope':'finite supplied statistical filter actual serial replay and exact-window comparison; no clock/network/state',
      **counts,'wrapped_timestamp_steps':wrap_steps,'max_gap_within_corpus':max_gap,'approximation_witnesses':records,
      'historical_overlap_explicit':True,'native_cold_objects_identical':True,'linked_shared_cold_identical':True,
      'source_sha256':sha(src),'base_receipt_sha256':sha(RECEIPT.read_bytes()),'native_object_sha256':sha(objs[0].read_bytes()),
      'linked_shared_sha256':sha((b/'linked-0.so').read_bytes()),'compiler_sha256':PIN,'full_upstream_verified':bool(a.original),
      'transcript_sha256':digest.hexdigest(),'live_scheduler_calls':0,'deployment':False}
    (b/'receipt.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps(report,sort_keys=True))
if __name__=='__main__':main()
